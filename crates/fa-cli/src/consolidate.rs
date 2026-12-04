//! `fa consolidate --period <code> [--as-known-at HEAD|<seq>|<RFC3339>]`
//! (plan §12.3): the consolidated balance sheet and income statement of a
//! multi-entity book's legal entities, with every elimination derived from
//! the journaled `OWNS` edges and the account roles, the noncontrolling
//! interest, and the proof that consolidated equity equals the members'
//! equity plus the eliminations and the NCI. Nothing is posted.
//!
//! It reads every entity's stock, so it is admitted as a whole-book read
//! before anything is observed: a token carrying any scope caveat is
//! refused, never filtered.

use std::borrow::Cow;

use fa::Book;
use fa::consolidation::Consolidation;
use fa_money::{Amount, UnitId};

use crate::args::Args;
use crate::cli::{
    Ctx, Fail, Out, admit_whole_book_read, hex, known_at_read_flag, registered_unit_code,
    render_amount, statement_presentation_basis, usage,
};
use crate::json::{Json, obj, s};

const EXAMPLE: &str = "fa consolidate --period FY2026-P03 [--functional] [--as-known-at HEAD|<seq>|<RFC3339>] [--certify] [--certificate-out <new-file>] --book <dir> --json";

pub(crate) fn consolidate_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 1 {
        return Err(usage(
            "fa consolidate takes no positional argument",
            EXAMPLE,
        ));
    }
    if args.flag_all("--period").len() != 1 {
        return Err(usage(
            "--period names the one period to consolidate",
            EXAMPLE,
        ));
    }
    if args.flag_all("--certificate-out").len() > 1 {
        return Err(usage(
            "--certificate-out may be supplied only once",
            EXAMPLE,
        ));
    }
    let period = args.flag("--period").unwrap_or_default().to_string();
    let who = ctx.principal(args);
    let functional = args.switch("--functional");
    let certify = args.switch("--certify") || args.flag("--certificate-out").is_some();
    let capability = ctx.capability(
        args,
        if certify {
            &["read", "produce"]
        } else {
            &["read"]
        },
    )?;
    let mut known_at = None;
    let out = &ctx.out;
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        if certify {
            fa_policy::admit_direct_write(&capability)
                .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
            admit_whole_book_read(
                book,
                &capability,
                &[fa_policy::Op::Produce],
                "consolidating the group",
            )?;
        }
        let scope = book.read_scope(who, &capability)??;
        let (seq, requested_utc_ns) = known_at_read_flag(args, book, out, &capability)?;
        if !certify {
            scope.admit_whole_book(seq)??;
        }
        if certify && requested_utc_ns.is_some() {
            return Err(usage(
                "a consolidation certificate binds a recorded sequence; an instant's TimeEvidence is not part of its format",
                format!(
                    "use --as-known-at {} to certify this consolidation",
                    seq.map_or_else(|| "HEAD".to_string(), |seq| seq.0.to_string())
                ),
            ));
        }
        if let Some(seq) = seq {
            let head = book.head()?;
            if seq > head {
                return Err(Fail::Refusal(fa_journal::Refusal::new(
                    fa_journal::refusal::code::STRUCTURE,
                    fa_journal::exit::USAGE,
                    format!("known-at {} is beyond the book head {}", seq.0, head.0),
                    "plan §7.5 (recorded/effective report coordinates)",
                    "select a retained known-at frontier at or before the book head",
                )));
            }
        }
        known_at = Some(seq);
        Ok(())
    })?;
    let known_at = known_at.flatten();
    if let Some(seq) = known_at {
        ctx.out.at_prefix(&book, seq);
    }
    let (group, functional_unit, certificate) = if certify {
        let certified = if functional {
            book.certify_functional_consolidation(who, &capability, &period, known_at)??
        } else {
            // Admission precedes loading, and the requested prefix (not merely
            // HEAD) decides whether cold retained native history is required.
            book.prepare_report_history(who, &capability, known_at)??;
            let selection = fa::ReportSelection::Consolidation {
                period: period.clone(),
            };
            book.read_scope(who, &capability)??
                .admit_report(&selection, known_at)??;
            book.certify_report(selection, known_at)??
        };
        match certified.report {
            fa::ReportOutput::Consolidation(group) if !functional => {
                (*group, None, Some(certified.certificate))
            }
            fa::ReportOutput::FunctionalConsolidation(report) if functional => (
                report.group,
                Some(report.base_unit),
                Some(certified.certificate),
            ),
            _ => {
                return Err(Fail::Internal(
                    "consolidation certification returned another report kind".into(),
                ));
            }
        }
    } else if functional {
        let report = book.functional_consolidation(who, &capability, &period, known_at)??;
        (report.group, Some(report.base_unit), None)
    } else {
        (
            book.consolidation(&period, known_at, &capability)??,
            None,
            None,
        )
    };
    let retained = certificate
        .as_ref()
        .map(|certificate| {
            crate::notary::retain_report_certificate(
                &mut book,
                &ctx.files,
                args,
                certificate,
                &capability,
            )
        })
        .transpose()?;
    let digest = certificate
        .as_ref()
        .map(|certificate| hex(&certificate.digest));
    render_consolidation_basis(&ctx.out, &book, &group, digest.as_deref(), functional_unit)?;
    if let (Some(certificate), Some((bytes, retained))) = (certificate.as_ref(), retained) {
        crate::notary::emit_report_certificate(&ctx.out, args, certificate, &bytes, &retained);
    }
    Ok(())
}

/// The `consolidation_run` event of one consolidation, with its certificate's
/// digest when it is certified; `fa replay` renders a replayed run here too.
pub(crate) fn render_consolidation(
    out: &Out,
    book: &Book,
    group: &Consolidation,
    certificate: Option<&str>,
) -> Result<(), Fail> {
    render_consolidation_basis(out, book, group, certificate, None)
}

pub(crate) fn render_functional_consolidation(
    out: &Out,
    book: &Book,
    report: &fa::FunctionalConsolidation,
    certificate: Option<&str>,
) -> Result<(), Fail> {
    render_consolidation_basis(
        out,
        book,
        &report.group,
        certificate,
        Some(report.base_unit),
    )
}

fn render_consolidation_basis(
    out: &Out,
    book: &Book,
    group: &Consolidation,
    certificate: Option<&str>,
    functional_unit: Option<UnitId>,
) -> Result<(), Fail> {
    out.at_prefix(book, group.known_at);
    let units = &book.context().units;
    let money =
        |unit: u32, mantissa: i128| render_amount(Amount::new(UnitId(unit), mantissa), units);
    let account_code = |id: u128| {
        group
            .accounts
            .get(&id)
            .map_or_else(|| format!("{id:032x}"), |(code, _)| code.clone())
    };
    let entity_code = |id| group.entity_codes.get(&id).cloned().unwrap_or_default();

    let mut human = vec![format!(
        "consolidation of {} entities for {} through {} at sequence {} (NCI under {}; run {})",
        group.members.len(),
        group.period,
        group.effective_through.render(),
        group.known_at.0,
        group.rounding_law.name(),
        hex(&group.run_digest),
    )];
    let members: Vec<Json> = group
        .members
        .iter()
        .map(|m| {
            human.push(format!(
                "  {:<12} {}{}",
                m.code,
                m.name,
                match (&m.parent, m.ownership_bps) {
                    (Some(parent), Some(bps)) => format!("  (owned {bps} bps by {parent})"),
                    _ => String::new(),
                }
            ));
            obj(vec![
                ("code", s(&m.code)),
                ("name", s(&m.name)),
                ("parent", m.parent.as_ref().map_or(Json::Null, s)),
                (
                    "ownership_bps",
                    m.ownership_bps
                        .map_or(Json::Null, |bps| Json::Int(i128::from(bps))),
                ),
            ])
        })
        .collect();

    let mut render =
        |title: &str, list: &[fa::consolidation::EliminationEntry]| -> Result<Json, Fail> {
            human.push(title.to_string());
            let mut out = Vec::with_capacity(list.len());
            for elimination in list {
                human.push(format!("{}: {}", elimination.code, elimination.description));
                let mut legs = Vec::with_capacity(elimination.legs.len());
                for leg in &elimination.legs {
                    let debits = money(leg.unit_id, leg.debits)?;
                    let credits = money(leg.unit_id, leg.credits)?;
                    human.push(format!(
                        "  {:<12} {:<12} Dr {:>20}  Cr {:>20}",
                        entity_code(leg.entity_id),
                        account_code(leg.account_id),
                        debits,
                        credits
                    ));
                    legs.push(obj(vec![
                        ("entity", s(entity_code(leg.entity_id))),
                        ("account", s(format!("{:032x}", leg.account_id))),
                        ("code", s(account_code(leg.account_id))),
                        ("debits", s(debits)),
                        ("credits", s(credits)),
                    ]));
                }
                out.push(obj(vec![
                    ("code", s(&elimination.code)),
                    ("description", s(&elimination.description)),
                    (
                        "unit",
                        s(registered_unit_code(UnitId(elimination.unit_id), units)?),
                    ),
                    ("legs", Json::Arr(legs)),
                ]));
            }
            Ok(Json::Arr(out))
        };
    let eliminations = render(
        "balance sheet eliminations (from each member's stock):",
        &group.run.eliminations,
    )?;
    let income_eliminations = render(
        "income statement eliminations (from each member's activity in the period):",
        &group.run.income_eliminations,
    )?;

    let mut equity = Vec::with_capacity(group.run.equity_reconciliations.len());
    for eq in &group.run.equity_reconciliations {
        let m = |v| money(eq.unit_id, v);
        human.push(format!(
            "equity: parent {} + subsidiaries {} + eliminations {} + NCI {} = consolidated {} (controlling {})",
            m(eq.parent_total_equity)?,
            m(eq.subsidiaries_total_equity)?,
            m(eq.equity_eliminations)?,
            m(eq.non_controlling_interest_equity)?,
            m(eq.consolidated_total_equity)?,
            m(eq.controlling_interest_equity)?,
        ));
        equity.push(obj(vec![
            ("unit", s(registered_unit_code(UnitId(eq.unit_id), units)?)),
            ("parent_total_equity", s(m(eq.parent_total_equity)?)),
            (
                "subsidiaries_total_equity",
                s(m(eq.subsidiaries_total_equity)?),
            ),
            ("equity_eliminations", s(m(eq.equity_eliminations)?)),
            (
                "non_controlling_interest_equity",
                s(m(eq.non_controlling_interest_equity)?),
            ),
            (
                "controlling_interest_equity",
                s(m(eq.controlling_interest_equity)?),
            ),
            (
                "consolidated_total_equity",
                s(m(eq.consolidated_total_equity)?),
            ),
        ]));
    }

    let mut statement = |statement: &fa::Statement| -> Result<Json, Fail> {
        let (fields, text) =
            statement_presentation_basis(statement, units, functional_unit.is_some())?;
        human.push(text);
        Ok(obj(fields
            .into_iter()
            .map(|(key, value)| match key {
                "scope" => (
                    key,
                    s(if functional_unit.is_some() {
                        "multi-entity-book-functional-consolidated"
                    } else {
                        "multi-entity-book-consolidated"
                    }),
                ),
                _ => (key, value),
            })
            .collect()))
    };
    let balance_sheet = statement(&group.run.balance_sheet)?;
    let income_statement = statement(&group.run.income_statement)?;

    let mut fields = vec![
        ("period", s(&group.period)),
        ("known_at", Json::Int(i128::from(group.known_at.0))),
        ("effective_through", s(group.effective_through.render())),
        ("rounding_law", s(group.rounding_law.name())),
        ("run_digest", s(hex(&group.run_digest))),
        ("members", Json::Arr(members)),
        ("eliminations", eliminations),
        ("income_eliminations", income_eliminations),
        ("equity", Json::Arr(equity)),
        ("balance_sheet", balance_sheet),
        ("income_statement", income_statement),
    ];
    // The event declares all three fields (nullable), so native mode carries
    // them too, as its statements do: no shared unit, native amounts.
    match functional_unit {
        Some(base_unit) => fields.extend([
            ("functional", Json::Bool(true)),
            ("base_unit", s(registered_unit_code(base_unit, units)?)),
            ("valuation_basis", s("retained-base-amounts")),
        ]),
        None => fields.extend([
            ("functional", Json::Bool(false)),
            ("base_unit", Json::Null),
            ("valuation_basis", s("native-amounts")),
        ]),
    }
    out.event_with_certificate("consolidation_run", fields, &human.join("\n"), certificate);
    Ok(())
}

// ---------------------------------------------------------------------------
// fa recon (anchor | post | book-to-book | intercompany) — plan §12.2–12.3
// ---------------------------------------------------------------------------

const RECON_USAGE: &str = "fa recon <anchor|post|book-to-book|intercompany> ...";
const RECON_INTERCOMPANY_EXAMPLE: &str = "fa recon intercompany [--known-at HEAD|<seq>] [--effective-through YYYY-MM-DD] [--budget <work units>] [--certify | --certificate-out <new-file>] --book <dir> --json";
const RECON_ANCHOR_EXAMPLE: &str = "fa recon anchor (--parent-book <dir> [--parent-certificate <hex|file> | --parent-known-at HEAD|<seq>] | --parent-book-id <32-hex> --parent-known-at <seq>) --book <layer-dir> --json";
const RECON_POST_EXAMPLE: &str = "fa recon post --reason-code <M1-TEMP-DEPRECIATION|M1-PERM-MEALS|...> [--rule-oid <64-hex>] --intent <file|-> [--approval <vid>]... [--dry-run [--plan-out <new-file>]] --book <layer-dir> --json";
const RECON_BRIDGE_EXAMPLE: &str = "fa recon book-to-book (--period <code> | --as-of YYYY-MM-DD) (--parent-book <dir> [--ancestor-book <dir>]... [--parent-certificate <hex|file> | --parent-known-at HEAD|<seq>] | --parent-bundle <hex|file|-> --parent-key <64-hex>... (--parent-receipt <hex|file> | --parent-expect <64-hex>) [--parent-checkpoint <hex|file>]) [--as-known-at HEAD|<seq>|<RFC3339>] --book <layer-dir> --json";
const PORTABLE_PARENT_FLAGS: &[&str] = &[
    "--parent-bundle",
    "--parent-key",
    "--parent-receipt",
    "--parent-expect",
    "--parent-checkpoint",
];

fn unverified_parent_certificate() -> Fail {
    Fail::Refusal(fa_journal::Refusal::new(
        "FA-REF-194",
        fa_journal::refusal::exit::REFUSAL,
        "a parent certificate alone does not authenticate the parent book's snapshot",
        "plan §12.2, FA-INV-13 (authenticated parent snapshots)",
        "pass --parent-book <dir> with --parent-certificate on the host CLI, or supply an authenticated portable parent report bundle via --parent-bundle <hex|file> --parent-key <64-hex> (--parent-receipt <hex|file> | --parent-expect <64-hex>)",
    ))
}

pub(crate) fn recon_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let sub = args.positional.get(1).map(String::as_str);
    if args.flag("--ancestor-book").is_some() && sub != Some("book-to-book") {
        return Err(usage(
            "--ancestor-book is only used by recon book-to-book",
            RECON_BRIDGE_EXAMPLE,
        ));
    }
    if sub != Some("book-to-book") {
        for flag in PORTABLE_PARENT_FLAGS {
            if args.flag(flag).is_some() {
                return Err(usage(
                    format!("{flag} is only used by recon book-to-book"),
                    RECON_BRIDGE_EXAMPLE,
                ));
            }
        }
    }
    match sub {
        Some("anchor") => recon_anchor(ctx, args),
        Some("post") => recon_post(ctx, args),
        Some("book-to-book") => recon_book_to_book(ctx, args),
        Some("intercompany") => recon_intercompany(ctx, args),
        _ => Err(usage(
            "fa recon requires a subcommand: anchor, post, book-to-book, or intercompany",
            RECON_USAGE,
        )),
    }
}

/// The plan's reconciliation spelling uses the same procedure, authority,
/// budget, retained certificate and replay path as an explicit procedure run.
/// Reject every adjustment-layer option instead of silently ignoring it.
fn recon_intercompany(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 2 {
        return Err(usage(
            "fa recon intercompany takes no further positional arguments",
            RECON_INTERCOMPANY_EXAMPLE,
        ));
    }
    let registry = crate::verbs::registry().map_err(|error| Fail::Internal(error.into()))?;
    for flag in args.flags.keys() {
        if !registry.global.flags.contains(flag)
            && ![
                "--grant",
                "--known-at",
                "--as-known-at",
                "--effective-through",
                "--budget",
                "--certificate-out",
            ]
            .contains(&flag.as_str())
        {
            return Err(usage(
                format!("{flag} is not an intercompany reconciliation option"),
                RECON_INTERCOMPANY_EXAMPLE,
            ));
        }
    }
    for switch in &args.switches {
        if !registry.global.switches.contains(switch) && switch != "--certify" {
            return Err(usage(
                format!("{switch} is not an intercompany reconciliation option"),
                RECON_INTERCOMPANY_EXAMPLE,
            ));
        }
    }
    let mut run = args.clone();
    run.positional = vec![
        "procedure".into(),
        "run".into(),
        "recon.intercompany".into(),
    ];
    crate::cli::procedure_cmd(ctx, &run)
}

fn parse_id128_hex(raw: &str, flag: &str) -> Result<fa_model::Id128, Fail> {
    let trimmed = raw.trim();
    if trimmed.len() != 32 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(usage(
            format!("{flag} `{raw}` must be a 32-character hex book id"),
            RECON_ANCHOR_EXAMPLE,
        ));
    }
    let mut out = [0u8; 16];
    for (idx, chunk) in trimmed.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let s = std::str::from_utf8(chunk).unwrap_or("");
        out[idx] = u8::from_str_radix(s, 16).map_err(|_| {
            usage(
                format!("{flag} `{raw}` must be a 32-character hex book id"),
                RECON_ANCHOR_EXAMPLE,
            )
        })?;
    }
    Ok(fa_model::Id128(out))
}

fn parse_parent_known_at(
    raw: &str,
    head: fgdb_types::CommitSeq,
) -> Result<fgdb_types::CommitSeq, Fail> {
    if raw == "HEAD" {
        return Ok(head);
    }
    let seq = raw.parse::<u64>().map_err(|_| {
        usage(
            format!("--parent-known-at `{raw}` must be HEAD or a positive integer sequence"),
            RECON_BRIDGE_EXAMPLE,
        )
    })?;
    if seq == 0 || seq > head.0 {
        return Err(usage(
            format!(
                "--parent-known-at {seq} is outside the parent book's committed range 1..={}",
                head.0
            ),
            RECON_BRIDGE_EXAMPLE,
        ));
    }
    Ok(fgdb_types::CommitSeq(seq))
}

fn read_parent_certificate(
    files: &crate::cli::Files,
    raw: &str,
) -> Result<fa::ReportCertificate, Fail> {
    let trimmed = raw.trim();
    let is_inline_hex = trimmed != "-"
        && trimmed.len() >= 64
        && trimmed.len().is_multiple_of(2)
        && trimmed.bytes().all(|b| b.is_ascii_hexdigit());
    let bytes = if is_inline_hex {
        decode_unlimited_hex(trimmed, "--parent-certificate")?
    } else {
        let raw_bytes = files.read_bytes(trimmed)?;
        if let Ok(as_str) = std::str::from_utf8(&raw_bytes) {
            let clean = as_str.trim();
            if clean.len() >= 64
                && clean.len().is_multiple_of(2)
                && clean.bytes().all(|b| b.is_ascii_hexdigit())
            {
                decode_unlimited_hex(clean, "--parent-certificate")?
            } else {
                raw_bytes
            }
        } else {
            raw_bytes
        }
    };
    let cert = fa::ReportCertificate::decode(&bytes).map_err(Fail::Refusal)?;
    if cert.output_format() != fa::certificate::OUTPUT_FORMAT {
        return Err(usage(
            format!(
                "--parent-certificate carries output format `{}`, expected `{}`",
                cert.output_format(),
                fa::certificate::OUTPUT_FORMAT
            ),
            "certify a native cumulative stock trial balance in the parent book (`fa tb --period <code> --certify --book <parent-dir>`)",
        ));
    }
    Ok(cert)
}

fn decode_unlimited_hex(hex_text: &str, flag: &str) -> Result<Vec<u8>, Fail> {
    if hex_text.is_empty() || !hex_text.len().is_multiple_of(2) {
        return Err(usage(
            format!("{flag} must be even-length hex"),
            RECON_BRIDGE_EXAMPLE,
        ));
    }
    let mut out = Vec::with_capacity(hex_text.len() / 2);
    for pair in hex_text.as_bytes().as_chunks::<2>().0 {
        let s = std::str::from_utf8(pair).unwrap_or("");
        let byte = u8::from_str_radix(s, 16).map_err(|_| {
            usage(
                format!("{flag} contains non-hex characters"),
                RECON_BRIDGE_EXAMPLE,
            )
        })?;
        out.push(byte);
    }
    Ok(out)
}

fn read_portable_bytes(
    files: &crate::cli::Files,
    bound_or_daemon: bool,
    raw: &str,
    flag: &str,
) -> Result<Vec<u8>, Fail> {
    let trimmed = raw.trim();
    if bound_or_daemon {
        if trimmed.is_empty()
            || !trimmed.len().is_multiple_of(2)
            || !trimmed.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(usage(
                format!(
                    "{flag} must be inline even-length hex in a daemon or launch-bound request; host filesystem paths are not accepted"
                ),
                RECON_BRIDGE_EXAMPLE,
            ));
        }
        return decode_unlimited_hex(trimmed, flag);
    }
    let is_inline_hex = trimmed != "-"
        && trimmed.len() >= 64
        && trimmed.len().is_multiple_of(2)
        && trimmed.bytes().all(|b| b.is_ascii_hexdigit());
    if is_inline_hex {
        decode_unlimited_hex(trimmed, flag)
    } else {
        let raw_bytes = files.read_bytes(trimmed)?;
        if let Ok(as_str) = std::str::from_utf8(&raw_bytes) {
            let clean = as_str.trim();
            if clean.len() >= 64
                && clean.len().is_multiple_of(2)
                && clean.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return decode_unlimited_hex(clean, flag);
            }
        }
        Ok(raw_bytes)
    }
}

fn open_parent_book(
    files: &crate::cli::Files,
    bound_or_daemon: bool,
    raw_dir: &str,
    capability: &fa_policy::Capability,
) -> Result<Book, Fail> {
    fa_policy::require(capability, fa_policy::Op::Read, "reading the parent book")
        .and_then(|()| fa_policy::reach(capability, &fa_policy::Reach::whole_book(true), None))
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    if bound_or_daemon {
        return Err(usage(
            "--parent-book cannot open an arbitrary host directory in a daemon or launch-bound request",
            "supply an authenticated portable parent report bundle inline via --parent-bundle <hex> --parent-key <64-hex> (--parent-receipt <hex> | --parent-expect <64-hex>), or run on the host CLI with --parent-book <dir>",
        ));
    }
    let dir = files.resolve(raw_dir);
    if !crate::lease::Lease::is_book_dir(&dir) {
        return Err(Fail::Environment(format!(
            "--parent-book `{}` is not a FrankenAccounting book directory",
            dir.display()
        )));
    }
    let keys = fa::BookKeys::load(&dir.join("book.keys"))?;
    let parent = Book::open_dir(&dir, keys, fa::Entropy::production())?;
    admit_whole_book_read(&parent, capability, &[], "reading the parent book")?;
    Ok(parent)
}

/// Resolve the explicit chain at its historical anchors, then compose it from
/// the primary book outwards. Directory order is immediate ancestor first.
/// Every source is admitted under current whole-book Read authority before
/// its anchor is observed, and every native certificate is replayed before a
/// source can leave this function. No source certificate is published here.
fn replay_parent_chain(
    files: &crate::cli::Files,
    bound_or_daemon: bool,
    capability: &fa_policy::Capability,
    layer_id: fa_model::Id128,
    parent: Book,
    certificate: fa::ReportCertificate,
    ancestor_dirs: &[&str],
) -> Result<fa::consolidation::ReplayedParentTrialBalance, Fail> {
    // Decode only the requested civil cutoff here. These bytes grant no
    // authority and are not accepted as output: native replay below validates
    // this certificate and each ancestor before returning the complete source.
    let selected = fa_registers::TrialBalance::decode(&certificate.output).map_err(|error| {
        usage(
            format!("parent trial-balance output cannot be decoded: {error}"),
            RECON_BRIDGE_EXAMPLE,
        )
    })?;
    let through = selected
        .effective_through
        .filter(|_| !selected.activity)
        .ok_or_else(|| {
            usage(
                "the parent certificate must select cumulative stock through a civil date",
                RECON_BRIDGE_EXAMPLE,
            )
        })?;
    let mut seen = std::collections::BTreeSet::from([layer_id]);
    let mut layers: Vec<(Book, fa::ReportCertificate)> = Vec::new();
    let mut directories = ancestor_dirs.iter();
    let mut current = parent;
    let mut current_certificate = certificate;
    loop {
        if !seen.insert(current.context().book_id) {
            return Err(usage(
                "an adjustment-layer parent chain cannot repeat a book",
                "supply each immediate ancestor once, ending at a primary book",
            ));
        }
        match current.book_kind_at(Some(current_certificate.known_at), capability)?? {
            fa::BookKind::Primary => {
                if directories.next().is_some() {
                    return Err(usage(
                        "--ancestor-book includes an unused source after the primary book",
                        "list only the immediate ancestors in order, ending at the primary book",
                    ));
                }
                let mut source =
                    current.replay_parent_trial_balance(capability, &current_certificate)??;
                while let Some((layer, local_certificate)) = layers.pop() {
                    source = layer.replay_layered_parent_trial_balance(
                        capability,
                        &local_certificate,
                        &source,
                    )??;
                }
                return Ok(source);
            }
            fa::BookKind::AdjustmentLayer {
                parent_book_id,
                parent_known_at,
            } => {
                if seen.contains(&parent_book_id) {
                    return Err(usage(
                        "the recorded adjustment-layer anchors contain a cycle",
                        "use an acyclic parent chain whose ancestors end at a primary book",
                    ));
                }
                let Some(directory) = directories.next() else {
                    return Err(usage(
                        format!(
                            "parent book {} is an adjustment layer; its inherited stock requires ancestor {} at sequence {parent_known_at}",
                            current.context().book_id.to_hex(),
                            parent_book_id.to_hex(),
                        ),
                        "append --ancestor-book <dir> for each immediate ancestor, ending at the primary book",
                    ));
                };
                let mut ancestor = open_parent_book(files, bound_or_daemon, directory, capability)?;
                if ancestor.context().book_id != parent_book_id {
                    return Err(usage(
                        format!(
                            "--ancestor-book `{directory}` has book id {}, but the historical anchor requires {}",
                            ancestor.context().book_id.to_hex(),
                            parent_book_id.to_hex(),
                        ),
                        "order --ancestor-book values from the immediate parent's parent through to the primary book",
                    ));
                }
                let at = fgdb_types::CommitSeq(parent_known_at);
                ancestor.prepare_report_history(capability.holder(), capability, Some(at))??;
                let ancestor_certificate = ancestor
                    .certify_trial_balance(fa::TrialBalanceSelection::AsOf(through), Some(at))??
                    .certificate;
                layers.push((current, current_certificate));
                current = ancestor;
                current_certificate = ancestor_certificate;
            }
        }
    }
}

fn recon_anchor(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 2 {
        return Err(usage(
            "fa recon anchor takes no extra positional arguments",
            RECON_ANCHOR_EXAMPLE,
        ));
    }
    let bound_or_daemon = ctx.authority().is_some() || ctx.routed_through_daemon();
    let capability = ctx.capability(
        args,
        if args.flag("--parent-book").is_some() {
            &["schema_change", "read"]
        } else {
            &["schema_change"]
        },
    )?;
    let mut book = ctx.books.open_admitted(args, |book| {
        fa_policy::admit_class(
            &capability,
            &fa_policy::Intent {
                principal: capability.holder(),
                trunk: true,
                op: fa_policy::Op::SchemaChange,
                book: book.context().book_id,
                legs: &[],
            },
            fa_model::EntryClass::SCHEMA_CONTROL,
        )
        .map_err(|d| Fail::Refusal(fa_journal::policy::refusal(&d)))?;
        book.admit_current(&capability)??;
        Ok(())
    })?;

    let has_cert = args.flag("--parent-certificate").is_some();
    let has_book = args.flag("--parent-book").is_some();
    let has_id = args.flag("--parent-book-id").is_some();
    if has_cert && !has_book {
        return Err(unverified_parent_certificate());
    }
    if has_book == has_id {
        return Err(usage(
            "pass exactly one of --parent-book or --parent-book-id; --parent-certificate additionally requires --parent-book",
            RECON_ANCHOR_EXAMPLE,
        ));
    }

    let (parent_book_id, parent_known_at) = if let Some(parent_dir) = args.flag("--parent-book") {
        let mut parent = open_parent_book(&ctx.files, bound_or_daemon, parent_dir, &capability)?;
        if let Some(cert_raw) = args.flag("--parent-certificate") {
            if args.flag("--parent-known-at").is_some() {
                return Err(usage(
                    "--parent-certificate already binds parent_known_at; omit --parent-known-at",
                    RECON_ANCHOR_EXAMPLE,
                ));
            }
            let certificate = read_parent_certificate(&ctx.files, cert_raw)?;
            parent.prepare_report_history(
                capability.holder(),
                &capability,
                Some(certificate.known_at),
            )??;
            let source = parent.replay_parent_trial_balance(&capability, &certificate)??;
            (source.book_id(), source.known_at())
        } else {
            let head = parent.head()?;
            let seq = match args.flag("--parent-known-at") {
                Some(raw) => parse_parent_known_at(raw, head)?,
                None => head,
            };
            (parent.context().book_id, seq)
        }
    } else {
        let id_raw = args.require("--parent-book-id", "<32-hex>")?;
        let seq_raw = args.require("--parent-known-at", "<seq>")?;
        let id = parse_id128_hex(id_raw, "--parent-book-id")?;
        let seq = seq_raw.parse::<u64>().map_err(|_| {
            usage(
                format!("--parent-known-at `{seq_raw}` must be a positive integer sequence"),
                RECON_ANCHOR_EXAMPLE,
            )
        })?;
        (id, fgdb_types::CommitSeq(seq))
    };

    let anchored = book.anchor_adjustment_layer(&capability, parent_book_id, parent_known_at)??;
    ctx.out.at_book(&book)?;
    let human = format!(
        "anchored book {} as AdjustmentLayer of parent {} at parent_known_at {} (recorded at {}, document {})",
        book.context().book_id.to_hex(),
        anchored.parent_book_id.to_hex(),
        anchored.parent_known_at.0,
        anchored.recorded_at.0,
        hex(&anchored.document_oid.0),
    );
    ctx.out.event(
        "adjustment_layer_anchored",
        vec![
            ("layered_book_id", s(book.context().book_id.to_hex())),
            ("parent_book_id", s(anchored.parent_book_id.to_hex())),
            (
                "parent_known_at",
                Json::Int(i128::from(anchored.parent_known_at.0)),
            ),
            ("document_oid", s(hex(&anchored.document_oid.0))),
            ("doc_commit", s(hex(&anchored.doc_commit))),
            ("recorded_at", Json::Int(i128::from(anchored.recorded_at.0))),
            ("already_recorded", Json::Bool(anchored.already_recorded)),
        ],
        &human,
    );
    Ok(())
}

fn recon_post(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 2 {
        return Err(usage(
            "fa recon post takes no extra positional arguments",
            RECON_POST_EXAMPLE,
        ));
    }
    crate::cli::check_post_planning_options(args)?;
    let reason_raw = args.require("--reason-code", "<M1-...>")?;
    let Some(reason_code) = fa::BookToBookReasonCode::parse(reason_raw) else {
        let valid: Vec<&str> = fa::BookToBookReasonCode::ALL
            .iter()
            .map(|c| c.as_str())
            .collect();
        return Err(usage(
            format!(
                "unknown --reason-code `{reason_raw}`; valid codes: {}",
                valid.join(", ")
            ),
            RECON_POST_EXAMPLE,
        ));
    };
    let rule_version_oid = match args.flag("--rule-oid") {
        Some(raw) => fa_model::Oid(crate::document::hex32(raw, "--rule-oid")?),
        None => fa_model::Oid(fa_model::domain_digest(
            b"fa:book-to-book:manual-rule:v1",
            &[reason_code.as_str().as_bytes()],
        )),
    };
    let intent_path = args.require("--intent", "<file|->")?;
    let pre_cap = ctx.capability(args, &["post"])?;
    if pre_cap.profile() == fa_policy::Profile::Agent {
        return Err(Fail::Refusal(fa_journal::policy::refusal(
            &fa_policy::Denial::AgentOnTrunk,
        )));
    }
    fa_policy::require(
        &pre_cap,
        fa_policy::Op::Post,
        "posting an adjustment-layer entry",
    )
    .and_then(|()| fa_policy::admit_direct_write(&pre_cap))
    .map_err(|d| Fail::Refusal(fa_journal::policy::refusal(&d)))?;
    ctx.books.admit_current_before_input(args, &pre_cap)?;
    let text = ctx.files.read_text(intent_path)?;
    let doc = crate::json::parse(&text)
        .map_err(|e| usage(format!("{intent_path}: {e}"), RECON_POST_EXAMPLE))?;
    let who = ctx.principal(args);
    let capability = ctx.capability(args, crate::fx::posting_ops(&doc))?;
    let mut book = ctx.books.open_admitted(args, |book| {
        fa_policy::admit_base(
            &capability,
            &fa_policy::Intent {
                principal: who,
                trunk: true,
                op: fa_policy::Op::Post,
                book: book.context().book_id,
                legs: &[],
            },
        )
        .map_err(|d| Fail::Refusal(fa_journal::policy::refusal(&d)))?;
        crate::fx::admit_intent_sources(book, &capability, &doc)
    })?;

    let (mut req, class_name) =
        crate::cli::build_recon_post_request(&ctx.out, &mut book, args, &doc, who, capability)?;
    book.attach_book_to_book_tag(&mut req.proposal, reason_code, rule_version_oid)?;

    // Rebind any explicit `--approval <vid>` references to the tagged proposal_digest.
    if !args.flag_all("--approval").is_empty() {
        let digest = req
            .proposal
            .proposal_digest()
            .map_err(|e| Fail::Internal(format!("recon post proposal_digest: {e}")))?;
        let mut approvals = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        for raw_app in args.flag_all("--approval") {
            let approval_vid = crate::cli::parse_vid(raw_app, "--approval")?;
            if !seen.insert(approval_vid) {
                return Err(usage("duplicate --approval supplied", RECON_POST_EXAMPLE));
            }
            approvals.push(fa_model::ApprovalRef {
                approval_vid,
                approved_digest: digest,
            });
        }
        req.approvals = approvals;
    }

    if args.switch("--dry-run") {
        let intent = fa::PostIntent::new(req.proposal, req.approvals).map_err(|e| {
            usage(
                format!("cannot plan adjustment entry: {e}"),
                RECON_POST_EXAMPLE,
            )
        })?;
        let plan = book.plan(intent, &req.capability)??;
        return crate::cli::emit_post_plan(
            &ctx.out,
            &book,
            &ctx.files,
            args,
            &plan,
            &req.capability,
        );
    }
    let posted = book.post(req)??;
    ctx.out.at_book(&book)?;
    crate::cli::emit_posted(&ctx.out, posted, &class_name, false, None, None)
}

fn recon_book_to_book(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 2 {
        return Err(usage(
            "fa recon book-to-book takes no extra positional arguments",
            RECON_BRIDGE_EXAMPLE,
        ));
    }
    let period = args.flag("--period").map(str::to_string);
    let as_of = match args.flag("--as-of") {
        Some(raw) => Some(
            fa_time::DateDay::parse(raw)
                .map_err(|e| usage(format!("--as-of `{raw}`: {e:?}"), RECON_BRIDGE_EXAMPLE))?,
        ),
        None => None,
    };
    if period.is_some() == as_of.is_some() {
        return Err(usage(
            "pass exactly one of --period <code> or --as-of YYYY-MM-DD",
            RECON_BRIDGE_EXAMPLE,
        ));
    }
    enum ParentSourceMode<'a> {
        NativeDir(&'a str),
        PortableBundle(&'a str),
    }

    let bound_or_daemon = ctx.authority().is_some() || ctx.routed_through_daemon();
    let capability = ctx.capability(args, &["read", "reconcile"])?;
    let mut parent_mode = None;
    let mut known_at = None;
    let out = &ctx.out;
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        admit_whole_book_read(
            book,
            &capability,
            &[fa_policy::Op::Reconcile],
            "reconciling a book-to-book bridge",
        )?;
        let dir = args.flag("--parent-book");
        let bundle = args.flag("--parent-bundle");
        if dir.is_some() && bundle.is_some() {
            return Err(usage(
                "pass either --parent-book <dir> or --parent-bundle <hex|file>, not both",
                RECON_BRIDGE_EXAMPLE,
            ));
        }
        let has_portable_aux = args.flag("--parent-key").is_some()
            || args.flag("--parent-receipt").is_some()
            || args.flag("--parent-expect").is_some()
            || args.flag("--parent-checkpoint").is_some();
        if let Some(dir) = dir {
            if has_portable_aux {
                return Err(usage(
                    "--parent-key, --parent-receipt, --parent-expect, and --parent-checkpoint require --parent-bundle and cannot be combined with --parent-book",
                    RECON_BRIDGE_EXAMPLE,
                ));
            }
            parent_mode = Some(ParentSourceMode::NativeDir(dir));
        } else if let Some(bundle) = bundle {
            if args.flag_all("--parent-bundle").len() > 1 {
                return Err(usage(
                    "--parent-bundle may be supplied only once",
                    RECON_BRIDGE_EXAMPLE,
                ));
            }
            for single in ["--parent-receipt", "--parent-expect", "--parent-checkpoint"] {
                if args.flag_all(single).len() > 1 {
                    return Err(usage(
                        format!("{single} may be supplied only once"),
                        RECON_BRIDGE_EXAMPLE,
                    ));
                }
            }
            for conflict in ["--ancestor-book", "--parent-certificate", "--parent-known-at"] {
                if args.flag(conflict).is_some() {
                    return Err(usage(
                        format!("{conflict} cannot be combined with --parent-bundle"),
                        RECON_BRIDGE_EXAMPLE,
                    ));
                }
            }
            parent_mode = Some(ParentSourceMode::PortableBundle(bundle));
        } else {
            return Err(if has_portable_aux {
                usage(
                    "--parent-bundle <hex|file> is required with --parent-key / --parent-receipt / --parent-expect / --parent-checkpoint",
                    RECON_BRIDGE_EXAMPLE,
                )
            } else if args.flag("--parent-certificate").is_some() {
                unverified_parent_certificate()
            } else {
                usage(
                    "pass either --parent-book <dir> or --parent-bundle <hex|file> --parent-key <64-hex> (--parent-receipt <hex|file> | --parent-expect <64-hex>)",
                    RECON_BRIDGE_EXAMPLE,
                )
            });
        }
        let at = known_at_read_flag(args, book, out, &capability)?.0;
        if let Some(seq) = at {
            let head = book.head()?;
            if seq > head {
                return Err(Fail::Refusal(fa_journal::Refusal::new(
                    fa_journal::refusal::code::STRUCTURE,
                    fa_journal::exit::USAGE,
                    format!("known-at {} is beyond the book head {}", seq.0, head.0),
                    "plan §7.5 (recorded/effective report coordinates)",
                    "select a retained known-at frontier at or before the book head",
                )));
            }
        }
        known_at = Some(at);
        Ok(())
    })?;
    let parent_mode = parent_mode
        .ok_or_else(|| Fail::Internal("parent source mode missing after admission".into()))?;
    let known_at = known_at.flatten();
    if let Some(seq) = known_at {
        ctx.out.at_prefix(&book, seq);
    }
    book.prepare_report_history(capability.holder(), &capability, known_at)??;
    let source = match parent_mode {
        ParentSourceMode::PortableBundle(raw_bundle) => {
            let raw_keys = args.flag_all("--parent-key");
            if raw_keys.is_empty() {
                return Err(usage(
                    "--parent-bundle requires at least one independently trusted --parent-key <64-hex>",
                    RECON_BRIDGE_EXAMPLE,
                ));
            }
            let mut trusted_keys = Vec::with_capacity(raw_keys.len());
            for raw_key in raw_keys {
                trusted_keys.push(crate::proof::fixed_hex::<32>(
                    raw_key.trim(),
                    "--parent-key",
                )?);
            }
            let via_stdin = raw_bundle.trim() == "-";
            let missing_stdin = || {
                usage(
                    "--parent-bundle - requires the caller to forward the binary parent report bundle on stdin",
                    "pipe the parent bundle into fa recon book-to-book --parent-bundle -, or pass its complete hex inline",
                )
            };
            let bundle_bytes = if bound_or_daemon && via_stdin {
                let crate::cli::Stdin::Forwarded(bytes) = &ctx.files.stdin else {
                    return Err(missing_stdin());
                };
                Cow::Borrowed(bytes.as_slice())
            } else {
                Cow::Owned(read_portable_bytes(
                    &ctx.files,
                    bound_or_daemon,
                    raw_bundle,
                    "--parent-bundle",
                )?)
            };
            if via_stdin && bundle_bytes.is_empty() {
                return Err(missing_stdin());
            }
            let receipt_bytes = args
                .flag("--parent-receipt")
                .map(|raw| {
                    read_portable_bytes(&ctx.files, bound_or_daemon, raw, "--parent-receipt")
                })
                .transpose()?;
            let checkpoint_bytes = args
                .flag("--parent-checkpoint")
                .map(|raw| {
                    read_portable_bytes(&ctx.files, bound_or_daemon, raw, "--parent-checkpoint")
                })
                .transpose()?;
            let expected_cert = args
                .flag("--parent-expect")
                .map(|raw| crate::proof::fixed_hex::<32>(raw.trim(), "--parent-expect"))
                .transpose()?;
            fa::ReplayedParentTrialBalance::verify_portable_parent(&fa::PortableParentBundle {
                bundle: &bundle_bytes,
                trusted_keys: &trusted_keys,
                expected_checkpoint: checkpoint_bytes.as_deref(),
                receipt: receipt_bytes.as_deref(),
                expected_certificate: expected_cert.as_ref(),
            })
            .map_err(Fail::Refusal)?
        }
        ParentSourceMode::NativeDir(parent_dir) => {
            let through = if let Some(code) = period.as_deref() {
                let row = book
                    .read_scope(capability.holder(), &capability)??
                    .period_at(code, known_at)??
                    .ok_or_else(|| {
                        usage(
                            format!(
                                "period `{code}` does not exist in the layer at the selected known-at"
                            ),
                            RECON_BRIDGE_EXAMPLE,
                        )
                    })?;
                fa_time::DateDay(row.end.0.checked_sub(1).ok_or_else(|| {
                    Fail::Internal("adjustment-layer period end underflow".into())
                })?)
            } else {
                as_of.expect("checked mutual exclusion")
            };
            let mut parent =
                open_parent_book(&ctx.files, bound_or_daemon, parent_dir, &capability)?;
            let certificate = if let Some(cert_raw) = args.flag("--parent-certificate") {
                if args.flag("--parent-known-at").is_some() {
                    return Err(usage(
                        "--parent-certificate already binds parent_known_at; omit --parent-known-at",
                        RECON_BRIDGE_EXAMPLE,
                    ));
                }
                let certificate = read_parent_certificate(&ctx.files, cert_raw)?;
                parent.prepare_report_history(
                    capability.holder(),
                    &capability,
                    Some(certificate.known_at),
                )??;
                certificate
            } else {
                let head = parent.head()?;
                let parent_seq = match args.flag("--parent-known-at") {
                    Some(raw) => parse_parent_known_at(raw, head)?,
                    None => head,
                };
                parent.prepare_report_history(
                    capability.holder(),
                    &capability,
                    Some(parent_seq),
                )??;
                // A layer owns its calendar. Parent period names and boundaries can
                // differ, so carry the selected layer's historical civil cutoff through
                // the whole source chain instead of matching current period codes.
                let selection = fa::TrialBalanceSelection::AsOf(through);
                // This read-only certificate is an internal replay input. It is
                // neither published nor exported under the caller's Read authority.
                parent
                    .certify_trial_balance(selection, Some(parent_seq))??
                    .certificate
            };
            replay_parent_chain(
                &ctx.files,
                bound_or_daemon,
                &capability,
                book.context().book_id,
                parent,
                certificate,
                &args.flag_all("--ancestor-book"),
            )?
        }
    };
    let recon = book.reconcile_book_to_book_from_parent(
        &capability,
        &source,
        period.as_deref(),
        as_of,
        known_at,
    )??;

    let bridge = &recon.bridge;
    ctx.out
        .at_prefix(&book, fgdb_types::CommitSeq(bridge.layered_known_at));
    let units = &book.context().units;
    let money =
        |unit: u32, mantissa: i128| render_amount(Amount::new(UnitId(unit), mantissa), units);
    let bridge_bytes = bridge
        .canonical_bytes()
        .map_err(|e| Fail::Internal(format!("encode book-to-book bridge: {e}")))?;

    let mut human = vec![format!(
        "book-to-book bridge: parent {} @ {} -> layer {} @ {} through {} (digest {})",
        bridge.parent_book_id.to_hex(),
        bridge.parent_known_at,
        bridge.layered_book_id.to_hex(),
        bridge.layered_known_at,
        recon.effective_through.render(),
        hex(&recon.bridge_digest.0),
    )];

    let mut rows_json = Vec::with_capacity(bridge.rows.len());
    for row in &bridge.rows {
        let p_str = money(row.unit_id, row.parent_net)?;
        let a_str = money(row.unit_id, row.adjustments_net)?;
        let l_str = money(row.unit_id, row.layered_net)?;
        let unit_code = recon
            .unit_codes
            .get(&row.unit_id)
            .cloned()
            .or_else(|| registered_unit_code(UnitId(row.unit_id), units).ok())
            .unwrap_or_else(|| row.unit_id.to_string());
        human.push(format!(
            "  {:<12} ({})  parent {:>16}  + adj {:>16}  = layer {:>16}",
            row.account_code, unit_code, p_str, a_str, l_str
        ));
        let mut exps_json = Vec::with_capacity(row.explanations.len());
        for exp in &row.explanations {
            let d_str = money(row.unit_id, exp.net_delta)?;
            human.push(format!(
                "      [{}] entry {:032x}  delta {:>16}  (permanent={})",
                exp.reason_code.as_str(),
                exp.entry_id,
                d_str,
                exp.reason_code.is_permanent(),
            ));
            exps_json.push(obj(vec![
                ("entry", s(format!("{:032x}", exp.entry_id))),
                ("rule_version_oid", s(hex(&exp.rule_version_oid.0))),
                ("reason_code", s(exp.reason_code.as_str())),
                ("permanent", Json::Bool(exp.reason_code.is_permanent())),
                ("net_delta", s(d_str)),
            ]));
        }
        rows_json.push(obj(vec![
            ("account", s(format!("{:032x}", row.account_id))),
            ("code", s(&row.account_code)),
            ("unit", s(unit_code)),
            ("parent_net", s(p_str)),
            ("adjustments_net", s(a_str)),
            ("layered_net", s(l_str)),
            ("explanations", Json::Arr(exps_json)),
        ]));
    }

    ctx.out.event(
        "book_to_book_reconciled",
        vec![
            ("parent_book_id", s(bridge.parent_book_id.to_hex())),
            (
                "parent_known_at",
                Json::Int(i128::from(bridge.parent_known_at)),
            ),
            ("layered_book_id", s(bridge.layered_book_id.to_hex())),
            (
                "layered_known_at",
                Json::Int(i128::from(bridge.layered_known_at)),
            ),
            ("period", recon.period.as_deref().map_or(Json::Null, s)),
            ("effective_through", s(recon.effective_through.render())),
            ("bridge_digest", s(hex(&recon.bridge_digest.0))),
            ("parent_source_digest", s(hex(&source.source_digest()))),
            (
                "parent_ancestry",
                Json::Arr(
                    source
                        .ancestry()
                        .iter()
                        .map(|(id, at)| {
                            obj(vec![
                                ("book_id", s(id.to_hex())),
                                ("known_at", Json::Int(i128::from(at.0))),
                            ])
                        })
                        .collect(),
                ),
            ),
            ("bytes", s(hex(&bridge_bytes))),
            ("rows", Json::Arr(rows_json)),
        ],
        &human.join("\n"),
    );
    Ok(())
}
