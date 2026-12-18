//! `fa export` (plan §8.6, §15.9): the committed journal at one coordinate
//! in an interop format. `fa-formats` writes the AICPA ADS GL package, OECD
//! SAF-T, the CSV GL extract, Beancount or hledger from the facade's single
//! `FormatJournal` selection, so every format exports the same legs. Each
//! export carries its coordinate certificate: the book, base unit, effective
//! through, known-at sequence, entry count and content digest. Nothing is
//! written to the book. `--out` names a new file (a new directory for the
//! four-table ADS package); without it the content is returned inline.

use fa_policy::Op;
use fa_time::DateDay;

use crate::args::Args;
use crate::cli::{Ctx, Fail, hex, known_at_read_flag, usage, write_new_output_file};
use crate::json::{Json, obj, s};

const EXAMPLE: &str = "fa export ads|saft|csv-gl|beancount|hledger|ndjson|xbrl (--period <code> | --as-of YYYY-MM-DD) [--as-known-at HEAD|<seq>|<RFC3339>] [--out <new path>] --json, fa export ads [--account <code>] (--period <code> | --as-of YYYY-MM-DD) --out <new dir> --with-proofs [--state <oid|latest>] --json, fa export saft (--period <code> | --as-of YYYY-MM-DD) --out <new dir> --with-proofs [--state <oid|latest>] --json, or fa export warehouse --connector snowflake|bigquery|s3 [--destination <ref>] (--report <C:oid|oid|certificate-file> | --period <code> | --as-of YYYY-MM-DD) [--as-known-at HEAD|<seq>|<RFC3339>] [--out <new path>] --json";
const WAREHOUSE_EXAMPLE: &str = "fa export warehouse --connector snowflake|bigquery|s3 [--destination <ref>] (--report <C:oid|oid|certificate-file> | --period <code> | --as-of YYYY-MM-DD) [--as-known-at HEAD|<seq>|<RFC3339>] [--out <new path>] --json";
/// The complete-prefix bundle and its receipt an ADS extract is proved with.
const PROOF_BUNDLE: &str = "ADS_Proof.fab";
const PROOF_RECEIPT: &str = "ADS_Proof.receipt";
/// The same pair beside a SAF-T extract.
const SAFT_PROOF_BUNDLE: &str = "SAFT_Proof.fab";
const SAFT_PROOF_RECEIPT: &str = "SAFT_Proof.receipt";
const SAFT_PROFILE: &str = "This extract uses the FrankenAccounting SAF-T profile. It writes transactions directly under GeneralLedgerEntries. OECD SAF-T 2.00 requires a Journal parent.";

/// The bundle and receipt file names a proved `format` package carries.
fn proof_files(format: &str) -> (&'static str, &'static str) {
    if format == "saft" {
        (SAFT_PROOF_BUNDLE, SAFT_PROOF_RECEIPT)
    } else {
        (PROOF_BUNDLE, PROOF_RECEIPT)
    }
}

fn reject_future_known_at(
    book: &fa::Book,
    capability: &fa_policy::Capability,
    seq: fgdb_types::CommitSeq,
) -> Result<(), Fail> {
    if let crate::cli::RecordedSeqCheck::BeyondHead(head) =
        crate::cli::check_recorded_seq_not_future(book, capability, seq)?
    {
        let msg = match head {
            Some(head) => format!("known-at sequence {} is beyond book head {}", seq.0, head.0),
            None => format!("known-at sequence {} is beyond book head", seq.0),
        };
        return Err(Fail::Book(fa::BookError::Registers(
            fa_registers::RegisterError::InvalidSelection(msg),
        )));
    }
    Ok(())
}

fn warehouse_report_through(
    book: &fa::Book,
    capability: &fa_policy::Capability,
    seq: fgdb_types::CommitSeq,
) -> Result<DateDay, Fail> {
    Ok(book
        .periods(capability)??
        .into_iter()
        .filter(|p| p.created_at <= seq)
        .map(|p| DateDay(p.end.0 - 1))
        .max()
        .or_else(|| book.opening_date())
        .unwrap_or(DateDay(0)))
}

/// One output file of an export: its name in the package and its bytes.
struct ExportFile {
    name: &'static str,
    content: String,
}

pub(crate) fn export_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let format = match args.positional.get(1).map(String::as_str) {
        Some(
            format @ ("ads" | "saft" | "csv-gl" | "beancount" | "hledger" | "ndjson" | "xbrl"
            | "warehouse" | "part370"),
        ) if args.positional.len() == 2 => format,
        Some(other) if args.positional.len() == 2 => {
            return Err(usage(format!("unknown export format `{other}`"), EXAMPLE));
        }
        _ => return Err(usage("export needs exactly one format", EXAMPLE)),
    };
    let account = args.flag("--account");
    if account.is_some() && format != "ads" {
        return Err(usage(
            "--account scopes an ADS extract to one account",
            "fa export ads --account <code> --period <code> --out <new dir> [--with-proofs] --json",
        ));
    }
    match format {
        "warehouse" => return export_warehouse_cmd(ctx, args),
        "part370" => return export_part370_cmd(ctx, args),
        _ => {}
    }
    for flag in ["--connector", "--destination", "--report"] {
        if args.flag(flag).is_some() {
            return Err(usage(
                format!("{flag} belongs to `fa export warehouse`"),
                WAREHOUSE_EXAMPLE,
            ));
        }
    }
    for flag in [
        "--period",
        "--as-of",
        "--as-known-at",
        "--known-at",
        "--out",
        "--state",
        "--account",
    ] {
        if args.flag_all(flag).len() > 1 {
            return Err(usage(format!("export takes only one {flag}"), EXAMPLE));
        }
    }
    let output = args.flag("--out");
    if output.is_some_and(|path| path.is_empty() || path == "-") {
        return Err(usage(
            "--out names a new file (a new directory for ads); - is not an output path",
            "omit --out to receive the complete export inline",
        ));
    }
    // An ADS or SAF-T extract with its proofs (plan §13.1, fa-2q91): the
    // complete prefix of a recorded accumulator state, and the extract
    // selected at exactly that state's sequence, so fa-verify ads or saft can
    // check every row. A proved SAF-T file is written into a new directory
    // beside its bundle and receipt, as the ADS package is.
    let with_proofs = args.switch("--with-proofs");
    if with_proofs
        && (!matches!(format, "ads" | "saft")
            || output.is_none()
            || args.flag("--as-known-at").is_some()
            || args.flag("--known-at").is_some())
    {
        return Err(usage(
            "--with-proofs proves an ADS or SAF-T package written to a new --out directory, at its proof state's own sequence: no --as-known-at",
            "fa export ads|saft --period <code> --out <new dir> --with-proofs [--state <oid|latest>] --json",
        ));
    }
    if !with_proofs && args.flag("--state").is_some() {
        return Err(usage(
            "--state selects the accumulator state for an ADS or SAF-T extract with --with-proofs",
            "add --with-proofs, or drop --state",
        ));
    }
    let state = match args.flag("--state") {
        None | Some("latest") => None,
        Some(text) => Some(fa_model::Oid(crate::proof::fixed_hex(text, "--state")?)),
    };
    // An export discloses the journal to an outsider, as a proof or a
    // bundle does: authority is checked before the book is read.
    let capability = ctx.capability(args, &["read", "produce"])?;
    for op in [Op::Read, Op::Produce] {
        fa_policy::require(&capability, op, "exporting the journal")
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    }
    if with_proofs {
        // The bundle checks whole-journal/checkpoint integrity at HEAD even
        // when its output is one account or an older state. Admit that reach
        // before opening the book or resolving a period's cutoff.
        fa_policy::reach(&capability, &fa_policy::Reach::whole_book(true), None)
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    }
    let selection = match (args.flag("--period"), args.flag("--as-of")) {
        (Some(code), None) => fa::TrialBalanceSelection::Periods(vec![code.to_string()]),
        (None, Some(date)) => fa::TrialBalanceSelection::AsOf(
            DateDay::parse(date)
                .map_err(|e| usage(format!("--as-of: {e}"), "--as-of YYYY-MM-DD"))?,
        ),
        _ => {
            return Err(usage(
                "export needs exactly one of --period <code> (through its last day) or --as-of YYYY-MM-DD",
                EXAMPLE,
            ));
        }
    };
    let mut proved = None;
    let mut requested = None;
    let out = &ctx.out;
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        let known_at = if with_proofs {
            book.admit_proof_cutoff(&capability)??
        } else {
            known_at_read_flag(args, book, out, &capability)?.0
        };
        let seq = book
            .read_scope(capability.holder(), &capability)??
            .admit_report(&selection.clone().into(), known_at)??;
        if known_at.is_some() {
            reject_future_known_at(book, &capability, seq)?;
        }
        requested = Some(known_at);
        Ok(())
    })?;
    let requested = requested.flatten();
    if let Some(seq) = requested {
        ctx.out.at_prefix(&book, seq);
    }
    // open_admitted commits the access receipt after admission. Only now may
    // an export observe its journal or construct proof bytes; HEAD resolves
    // after that receipt, while explicit historical/proof cuts stay pinned.
    let journal = {
        // The bundle is produced first (its own admission precedes every
        // read of the journal); the read scope borrows the book after it.
        // An account's bundle ends at the cutoff, so a --period cutoff is
        // read first under the admitted scope and checked again at the
        // proof's own sequence below.
        let planned_cutoff = match (with_proofs, account, &selection) {
            (true, Some(_), fa::TrialBalanceSelection::Periods(_)) => {
                let scope = book.read_scope(capability.holder(), &capability)??;
                let seq = scope.admit_report(&selection.clone().into(), requested)??;
                Some(cutoff_at(&scope, &selection, seq)?)
            }
            (true, Some(_), fa::TrialBalanceSelection::AsOf(day)) => Some(*day),
            _ => None,
        };
        let proved_at = if with_proofs {
            let scope = match (account, planned_cutoff) {
                (Some(code), Some(cutoff)) => fa::BundleScope::Index(fa::ScopeRequest::Account {
                    account: fa_model::account_vid(book.context().book_id, code),
                    from: i32::MIN,
                    to: cutoff.0,
                }),
                _ => fa::BundleScope::Prefix,
            };
            let request = fa::BundleRequest {
                scope,
                balances: Vec::new(),
                inline_documents: false,
            };
            let Some(produced) =
                book.produce_bundle(capability.holder(), &capability, state, &request)??
            else {
                return Err(fa_journal::Refusal::new(
                    fa::proof::code::PROOF_STATE_UNKNOWN,
                    fa_journal::exit::USAGE,
                    match state {
                        Some(oid) => format!(
                            "accumulator state {} is not on this book's recorded checkpoint chain",
                            hex(&oid.0)
                        ),
                        None => "the book has no recorded accumulator checkpoint to prove the extract against".into(),
                    },
                    "plan §13.1 (fa export ads --with-proofs proves the extract against a journaled AccumulatorState)",
                    "use fa verify accumulator --json to find a recorded state; the owner can publish one with fa checkpoint create --grant witness",
                )
                .into());
            };
            let through = produced.checkpoint.checkpoint.body.statement.through_seq;
            ctx.out.at_prefix(&book, through);
            proved = Some((produced, hex(&book.checkpoint_public_key())));
            Some(through)
        } else {
            None
        };
        let scope = book.read_scope(capability.holder(), &capability)??;
        let known_at = proved_at.or(requested);
        // An export is cumulative stock, even when --period names its
        // boundary. Admit that reach before reading any period or entry.
        let seq = scope.admit_report(&selection.clone().into(), known_at)??;
        let through = cutoff_at(&scope, &selection, seq)?;
        if planned_cutoff.is_some_and(|planned| planned != through) {
            return Err(Fail::Internal(format!(
                "the account bundle's cutoff is not the period's end at the proof state's sequence {}",
                seq.0
            )));
        }
        let journal = book.format_journal(&capability, through, Some(seq))??;
        // A migration chunk counts only when its run makes it visible.
        // Derive witness cells from the authenticated checkpoint, including
        // hidden chunks and units absent from the visible extract. An
        // account selection needs only its actual cells; whole-chart
        // exports retain their other balance witnesses as well.
        if let Some((first, key)) = proved.take() {
            let book_id = book.context().book_id;
            let account_vid = account.map(|code| fa_model::account_vid(book_id, code));
            let state = first.checkpoint.checkpoint.body.state_oid;
            let migration_cells = book.migration_balance_requests(
                capability.holder(),
                &capability,
                state,
                account_vid,
                through,
            )??;
            let mut cells: std::collections::BTreeSet<_> = migration_cells
                .iter()
                .map(|request| (request.account, request.unit))
                .collect();
            if account.is_none() {
                let mut units: std::collections::BTreeSet<u32> = journal
                    .entries
                    .iter()
                    .flat_map(|e| e.legs.iter().map(|l| l.amount.unit.0))
                    .collect();
                units.insert(book.base_unit().0);
                for declared in &journal.accounts {
                    let vid = fa_model::account_vid(book_id, &declared.code);
                    cells.extend(units.iter().map(|unit| (vid, *unit)));
                }
            }
            if cells.is_empty() {
                proved = Some((first, key));
            } else {
                let scope = account_vid.map_or(fa::BundleScope::Prefix, |account| {
                    fa::BundleScope::Index(fa::ScopeRequest::Account {
                        account,
                        from: i32::MIN,
                        to: through.0,
                    })
                });
                let balances = cells
                    .into_iter()
                    .map(|(account, unit)| fa::BalanceRequest {
                        account,
                        unit,
                        effective_through: Some(through.0),
                    })
                    .collect();
                let request = fa::BundleRequest {
                    scope,
                    balances,
                    inline_documents: false,
                };
                let again = book
                    .produce_bundle(capability.holder(), &capability, Some(state), &request)??
                    .ok_or_else(|| {
                        Fail::Internal(
                            "the proof state is no longer on the checkpoint chain".into(),
                        )
                    })?;
                if account.is_some() {
                    ctx.out.warn(format!(
                        "this account's migration balance proofs disclose all {} distinct checkpoint-prefix journal records and required migration witnesses; the bundle manifest declares this whole-prefix payload disclosure separately from the account's complete entry selection",
                        again.checkpoint.checkpoint.body.statement.leaf_count,
                    ));
                }
                proved = Some((again, key));
            }
        }
        match account {
            None => journal,
            Some(code) => journal.scoped_to_account(code).map_err(|_| {
                usage(
                    format!("no account `{code}` in this book's chart at {}", seq.0),
                    "name a chart account (fa chart show --json)",
                )
            })?,
        }
    };
    let activity = if format == "xbrl" {
        Some(book.xbrl_report_inputs(
            journal.coordinate.effective_through,
            Some(fgdb_types::CommitSeq(journal.coordinate.known_at_seq)),
            &capability,
        )??)
    } else {
        None
    };
    let files = render_files(format, &journal, None, activity.as_ref())?;
    let total: usize = files.iter().map(|f| f.content.len()).sum();
    let max_inline = crate::verbs::registry()
        .map_err(|e| Fail::Internal(e.into()))?
        .daemon
        .max_frame_bytes
        .saturating_sub(32 * 1024);
    if output.is_none() && total > max_inline {
        return Err(usage(
            format!(
                "the {format} export is {total} bytes, beyond the inline transport's {max_inline}; nothing was truncated"
            ),
            "write it to a new path with --out, or narrow it with --as-of or --period",
        ));
    }
    let mut paths = Vec::new();
    if let Some(path) = output {
        if format == "ads" || with_proofs {
            std::fs::create_dir(ctx.files.resolve(path)).map_err(|e| {
                usage(
                    format!("cannot create the {format} package directory {path}: {e}"),
                    "choose a new --out directory; an existing path is never reused",
                )
            })?;
            for file in &files {
                let inner = format!("{path}/{}", file.name);
                write_new_output_file(
                    &ctx.files,
                    &inner,
                    file.content.as_bytes(),
                    "export",
                    "--out",
                )?;
                paths.push(inner);
            }
            if let Some((produced, _)) = &proved {
                let (bundle, receipt) = proof_files(format);
                for (name, bytes) in [
                    (bundle, produced.bundle.bytes.as_slice()),
                    (receipt, produced.receipt.as_slice()),
                ] {
                    let inner = format!("{path}/{name}");
                    write_new_output_file(&ctx.files, &inner, bytes, "export", "--out")?;
                    paths.push(inner);
                }
            }
        } else {
            write_new_output_file(
                &ctx.files,
                path,
                files[0].content.as_bytes(),
                "export",
                "--out",
            )?;
            paths.push(path.to_string());
        }
    }
    let out = &ctx.out;
    let coordinate = &journal.coordinate;
    out.at_prefix(&book, fgdb_types::CommitSeq(coordinate.known_at_seq));
    out.effective(format!("as-of:{}", coordinate.effective_through.render()));
    let listed = files_json(&files, output.is_none());
    if format == "saft" {
        out.warn(SAFT_PROFILE);
    }
    out.event(
        "journal_exported",
        vec![
            ("format", s(format)),
            (
                "effective_through",
                s(coordinate.effective_through.render()),
            ),
            ("known_at", Json::Int(i128::from(coordinate.known_at_seq))),
            ("entries", Json::Int(i128::from(coordinate.entry_count))),
            ("accounts", Json::Int(journal.accounts.len() as i128)),
            ("content_digest", s(hex(&coordinate.content_digest))),
            ("certificate_digest", s(hex(&coordinate.certificate_digest))),
            ("out", output.map_or(Json::Null, s)),
            ("account_scope", account.map_or(Json::Null, s)),
            ("files", Json::Arr(listed)),
            (
                "proof",
                proved.as_ref().map_or(Json::Null, |(produced, key)| {
                    let statement = &produced.checkpoint.checkpoint.body.statement;
                    obj(vec![
                        ("bundle", s(proof_files(format).0)),
                        ("receipt", s(proof_files(format).1)),
                        ("bundle_digest", s(hex(&produced.bundle.digest))),
                        (
                            "state",
                            s(hex(&produced.checkpoint.checkpoint.body.state_oid.0)),
                        ),
                        (
                            "through_seq",
                            Json::Int(i128::from(statement.through_seq.0)),
                        ),
                        (
                            "completeness",
                            s(if account.is_some() {
                                "scope_index_complete"
                            } else {
                                "seq_range_complete"
                            }),
                        ),
                        ("checkpoint_public_key", s(key.as_str())),
                    ])
                }),
            ),
        ],
        &format!(
            "exported {} entries through {} at known-at {} as {format}{}",
            coordinate.entry_count,
            coordinate.effective_through.render(),
            coordinate.known_at_seq,
            if paths.is_empty() {
                String::new()
            } else {
                format!(" to {}", paths.join(", "))
            },
        ),
    );
    Ok(())
}

/// The inclusive effective cutoff an export selects at `seq`: the last day
/// of the --period named, or the --as-of day.
fn cutoff_at(
    scope: &fa::ReadScope<'_>,
    selection: &fa::TrialBalanceSelection,
    seq: fgdb_types::CommitSeq,
) -> Result<DateDay, Fail> {
    match selection {
        fa::TrialBalanceSelection::Periods(periods) => {
            let code = &periods[0];
            let period = scope.period_at(code, Some(seq))??.ok_or_else(|| {
                usage(
                    format!("no period `{code}` in this book at {}", seq.0),
                    "select a period recorded at the requested known-at sequence",
                )
            })?;
            Ok(DateDay(period.end.0 - 1))
        }
        fa::TrialBalanceSelection::AsOf(day) => Ok(*day),
        fa::TrialBalanceSelection::Activity(_) => Err(Fail::Internal(
            "an export cannot select period activity".into(),
        )),
    }
}

/// The four tables of an ADS package, in the order `fa export ads` writes
/// them into its directory.
pub(crate) const ADS_FILES: [&str; 4] = [
    "Chart_of_Accounts.txt",
    "GL_Detail.txt",
    "Trial_Balance.txt",
    "ADS_Coordinate_Certificate.toml",
];

/// The files `fa export <format>` writes for `journal`, in package order.
fn render_files(
    format: &str,
    journal: &fa_formats::FormatJournal,
    equity: Option<&fa_formats::xbrl::XbrlEquityAttribution>,
    activity: Option<&fa_formats::xbrl::XbrlReportInputs>,
) -> Result<Vec<ExportFile>, Fail> {
    let written = |e: fa_formats::FormatError| Fail::Internal(format!("{format} writer: {e}"));
    Ok(match format {
        "ads" => {
            let package = fa_formats::ads::write_ads_package(journal).map_err(written)?;
            let [chart, detail, trial, certificate] = ADS_FILES;
            vec![
                ExportFile {
                    name: chart,
                    content: package.chart_of_accounts,
                },
                ExportFile {
                    name: detail,
                    content: package.gl_detail,
                },
                ExportFile {
                    name: trial,
                    content: package.trial_balance,
                },
                ExportFile {
                    name: certificate,
                    content: package.certificate_toml,
                },
            ]
        }
        "saft" => vec![ExportFile {
            name: "SAF-T.xml",
            content: fa_formats::saft::write_saft_xml(journal).map_err(written)?,
        }],
        "csv-gl" => vec![ExportFile {
            name: "gl.csv",
            content: fa_formats::csv_gl::write_csv_gl(journal),
        }],
        "beancount" => vec![ExportFile {
            name: "journal.beancount",
            content: fa_formats::beancount::write_beancount(journal).map_err(written)?,
        }],
        "ndjson" => vec![ExportFile {
            name: "gl.ndjson",
            content: fa_formats::csv_gl::write_ndjson_gl_stream(journal).map_err(written)?,
        }],
        "xbrl" => vec![ExportFile {
            name: "instance.xbrl",
            content: match (activity, equity) {
                (Some(inputs), _) => {
                    fa_formats::xbrl::write_format_journal_xbrl_xml_with_activity(journal, inputs)
                }
                (None, Some(attribution)) => {
                    fa_formats::xbrl::write_format_journal_xbrl_xml_with_equity(
                        journal,
                        attribution,
                    )
                }
                (None, None) => fa_formats::xbrl::write_legacy_format_journal_xbrl_xml(journal),
            }
            .map_err(written)?,
        }],
        _ => vec![ExportFile {
            name: "journal.hledger",
            content: fa_formats::beancount::write_hledger(journal).map_err(written)?,
        }],
    })
}

/// Role classification is journaled and historical. Read it under the same
/// capability and fixed sequence as the export; neither account labels nor
/// role declarations in a delivered XBRL instance are evidence of the role.
fn xbrl_equity_attribution(
    book: &fa::Book,
    journal: &fa_formats::FormatJournal,
    capability: &fa_policy::Capability,
) -> Result<fa_formats::xbrl::XbrlEquityAttribution, Fail> {
    let at = fgdb_types::CommitSeq(journal.coordinate.known_at_seq);
    let (observed, roles) = book.account_roles(Some(at), capability)??;
    if observed != at {
        return Err(Fail::Internal(
            "XBRL roles and journal have different known-at coordinates".into(),
        ));
    }
    let minority = roles.accounts_with("noncontrolling_interest");
    let noncontrolling_accounts = journal
        .accounts
        .iter()
        .filter(|account| {
            minority.contains(&fa_model::account_vid(
                book.context().book_id,
                &account.code,
            ))
        })
        .map(|account| account.code.clone())
        .collect::<std::collections::BTreeSet<_>>();
    if noncontrolling_accounts.len() != minority.len() {
        return Err(Fail::Internal(
            "an XBRL equity role names an account absent from the historical chart".into(),
        ));
    }
    Ok(fa_formats::xbrl::XbrlEquityAttribution {
        noncontrolling_accounts,
    })
}

/// Each file's name, length and digest (fa:export-file:v1), with its
/// content when it is returned inline.
fn files_json(files: &[ExportFile], inline: bool) -> Vec<Json> {
    files
        .iter()
        .map(|file| {
            obj(vec![
                ("name", s(file.name)),
                ("bytes", Json::Int(file.content.len() as i128)),
                (
                    "digest",
                    s(hex(&fa_model::domain_digest(
                        b"fa:export-file:v1",
                        &[file.content.as_bytes()],
                    ))),
                ),
                (
                    "content",
                    if inline {
                        s(file.content.as_str())
                    } else {
                        Json::Null
                    },
                ),
            ])
        })
        .collect()
}

const PART370_EXAMPLE: &str = "fa export part370 --as-of YYYY-MM-DD [--as-known-at HEAD|<seq>|<RFC3339>] [--out <new dir>] --json";

/// The files of a Part 370 package, in the order they are written.
pub(crate) const PART370_FILES: [&str; 5] = [
    "customer.txt",
    "account.txt",
    "account_participant.txt",
    "pending.txt",
    "Part370_Certificate.toml",
];

/// `fa export part370` (plan §15.6 workflow 3, bead `fa-p370`): the four
/// FDIC 12 CFR Part 370 files at an end-of-day effective date and known-at
/// prefix, from the book's deposit instruments, their participant profiles
/// and customers, posted balances and open holds, with the owner-capacity
/// aggregation and the package's certificate. It discloses customer
/// identities to an outsider, so it reads the whole book under read and
/// produce authority.
fn export_part370_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    for flag in [
        "--period",
        "--state",
        "--connector",
        "--destination",
        "--report",
    ] {
        if args.flag(flag).is_some() {
            return Err(usage(
                format!(
                    "{flag} does not apply to a Part 370 package: it is one end-of-day effective date"
                ),
                PART370_EXAMPLE,
            ));
        }
    }
    if args.switch("--with-proofs") {
        return Err(usage(
            "--with-proofs proves an ADS or SAF-T extract; a Part 370 package carries its own certificate",
            PART370_EXAMPLE,
        ));
    }
    for flag in ["--as-of", "--as-known-at", "--known-at", "--out"] {
        if args.flag_all(flag).len() > 1 {
            return Err(usage(
                format!("export takes only one {flag}"),
                PART370_EXAMPLE,
            ));
        }
    }
    let as_of = match args.flag("--as-of") {
        Some(date) => DateDay::parse(date)
            .map_err(|e| usage(format!("--as-of: {e}"), "--as-of YYYY-MM-DD"))?,
        None => {
            return Err(usage(
                "export part370 needs --as-of YYYY-MM-DD, the end-of-day effective date",
                PART370_EXAMPLE,
            ));
        }
    };
    let output = args.flag("--out");
    if output.is_some_and(|path| path.is_empty() || path == "-") {
        return Err(usage(
            "--out names a new directory for the package; - is not an output path",
            "omit --out to receive the package inline",
        ));
    }
    let capability = ctx.capability(args, &["read", "produce"])?;
    for op in [Op::Read, Op::Produce] {
        fa_policy::require(&capability, op, "exporting Part 370 deposit records")
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    }
    let who = capability.holder();
    let mut known_at = None;
    let out = &ctx.out;
    let book = ctx.books.open_admitted_unstamped(args, |book| {
        let scope = book.read_scope(who, &capability)??;
        let at = known_at_read_flag(args, book, out, &capability)?.0;
        let _ = scope.admit_whole_book(at)??;
        if let Some(seq) = at {
            reject_future_known_at(book, &capability, seq)?;
        }
        known_at = Some(at);
        Ok(())
    })?;
    let known_at = known_at.flatten();
    if let Some(seq) = known_at {
        ctx.out.at_prefix(&book, seq);
    }
    let bank = book.part370_book(as_of, known_at, &capability)??;
    let (bundle, files, owners) = part370_package(&bank)?;
    let coordinate = &bundle.coordinate;
    let total: usize = files.iter().map(|f| f.content.len()).sum();
    let max_inline = crate::verbs::registry()
        .map_err(|e| Fail::Internal(e.into()))?
        .daemon
        .max_frame_bytes
        .saturating_sub(32 * 1024);
    if output.is_none() && total > max_inline {
        return Err(usage(
            format!(
                "the Part 370 package is {total} bytes, beyond the inline transport's {max_inline}; nothing was truncated"
            ),
            "write it to a new directory with --out",
        ));
    }
    let mut paths = Vec::new();
    if let Some(path) = output {
        std::fs::create_dir(ctx.files.resolve(path)).map_err(|e| {
            usage(
                format!("cannot create the Part 370 package directory {path}: {e}"),
                "choose a new --out directory; an existing path is never reused",
            )
        })?;
        for file in &files {
            let inner = format!("{path}/{}", file.name);
            write_new_output_file(
                &ctx.files,
                &inner,
                file.content.as_bytes(),
                "export",
                "--out",
            )?;
            paths.push(inner);
        }
    }
    let out = &ctx.out;
    out.at_prefix(&book, fgdb_types::CommitSeq(coordinate.known_at_seq));
    out.effective(format!("as-of:{}", bundle.effective_date.render()));
    out.event(
        "part370_exported",
        vec![
            ("effective_date", s(bundle.effective_date.render())),
            ("known_at", Json::Int(i128::from(coordinate.known_at_seq))),
            ("customers", Json::Int(bank.customers.len() as i128)),
            ("accounts", Json::Int(bank.accounts.len() as i128)),
            ("participants", Json::Int(bank.participants.len() as i128)),
            ("pending", Json::Int(bank.pending_items.len() as i128)),
            ("owners", Json::Arr(owners)),
            (
                "journal_certificate_digest",
                s(hex(&coordinate.certificate_digest)),
            ),
            (
                "certificate_digest",
                s(bundle.certificate_digest_hex.as_str()),
            ),
            ("out", output.map_or(Json::Null, s)),
            ("files", Json::Arr(files_json(&files, output.is_none()))),
        ],
        &format!(
            "exported Part 370 for {} deposit accounts and {} customers at {} (known-at {}){}",
            bank.accounts.len(),
            bank.customers.len(),
            bundle.effective_date.render(),
            coordinate.known_at_seq,
            if paths.is_empty() {
                String::new()
            } else {
                format!(" to {}", paths.join(", "))
            },
        ),
    );
    Ok(())
}

/// The Part 370 package of `bank`: its bundle, the five files in package
/// order (the four profile files and `Part370_Certificate.toml`), and the
/// owner rows as robot JSON. Export writes it; verification regenerates it
/// at the package's own coordinate and compares.
fn part370_package(
    bank: &fa_formats::part370::Part370BankBook,
) -> Result<
    (
        fa_formats::part370::Part370OutputBundle,
        Vec<ExportFile>,
        Vec<Json>,
    ),
    Fail,
> {
    let bundle = fa_formats::part370::generate_part370_bundle(bank).map_err(|error| {
        Fail::Refusal(fa_journal::Refusal::new(
            fa_journal::refusal::code::STRUCTURE,
            fa_journal::exit::USAGE,
            error.to_string(),
            "plan §15.6 workflow 3 (the FDIC Part 370 profile's file contract)",
            "correct the named deposit, participant or customer record (fa instrument profile, fa party identifiers) and export again",
        ))
    })?;
    let coordinate = &bundle.coordinate;
    let money = |mantissa: i128, scale: u8| fa_formats::format_exact_decimal(mantissa, scale);
    let mut certificate = format!(
        "format = \"fdic_part370_v1\"\nbook = \"{}\"\neffective_date = \"{}\"\nknown_at = {}\njournal_certificate_digest = \"{}\"\ncertificate_digest = \"{}\"\nsdia = \"{}\"\nallocation_law = \"LargestRemainder\"\nallocation_law_version = 1\n",
        coordinate.book_name,
        bundle.effective_date,
        coordinate.known_at_seq,
        hex(&coordinate.certificate_digest),
        bundle.certificate_digest_hex,
        money(bank.sdia_mantissa, 2),
    );
    let mut owners = Vec::with_capacity(bundle.owner_aggregations.len());
    for row in &bundle.owner_aggregations {
        certificate.push_str(&format!(
            "\n[[owner]]\ncustomer = \"{}\"\ncapacity = \"{}\"\nunit = \"{}\"\naggregate = \"{}\"\ninsured = \"{}\"\nuninsured = \"{}\"\n",
            row.cs_unique_id,
            row.orc_code.as_str(),
            row.unit_code,
            money(row.aggregate_balance_mantissa, row.scale),
            money(row.insured_amount_mantissa, row.scale),
            money(row.uninsured_amount_mantissa, row.scale),
        ));
        owners.push(obj(vec![
            ("customer", s(row.cs_unique_id.as_str())),
            ("capacity", s(row.orc_code.as_str())),
            ("unit", s(row.unit_code.as_str())),
            (
                "aggregate",
                s(money(row.aggregate_balance_mantissa, row.scale)),
            ),
            ("insured", s(money(row.insured_amount_mantissa, row.scale))),
            (
                "uninsured",
                s(money(row.uninsured_amount_mantissa, row.scale)),
            ),
        ]));
    }
    let files: Vec<ExportFile> = PART370_FILES
        .into_iter()
        .zip([
            bundle.customer_file.clone(),
            bundle.account_file.clone(),
            bundle.account_participant_file.clone(),
            bundle.pending_file.clone(),
            certificate,
        ])
        .map(|(name, content)| ExportFile { name, content })
        .collect();
    Ok((bundle, files, owners))
}

const VERIFY_EXAMPLE: &str = "fa verify export ads|saft|csv-gl|beancount|hledger|ndjson|xbrl|warehouse|part370 <the exported file, or the ads or part370 package directory> --json";
const VERIFY_FIX: &str = "export again with fa export at the coordinate you need and verify that file; an edited export is not the book's";
const VERIFY_CITE: &str = "plan §16 (export then import is the identity on folds) and the export's coordinate certificate (content_digest over the canonical journal, certificate_digest over its coordinate)";

fn replay_warehouse_report(
    book: &mut fa::Book,
    capability: &fa_policy::Capability,
    bytes: &[u8],
) -> Result<fa::ReportArtifact, Fail> {
    let artifact = crate::notary::decode_book_artifact(book, bytes)?;
    let principal = capability.holder();
    if artifact.family() == fa::ReportArtifactFamily::ScenarioDiff {
        let certificate = fa::ScenarioDiffCertificate::decode(bytes)?;
        book.prepare_report_history(principal, capability, Some(artifact.known_at()))??;
        book.replay_scenario_diff(principal, capability, &certificate)??;
    } else {
        book.replay_report_artifact_for_with_history(
            principal,
            capability,
            bytes,
            Some(artifact.digest()),
            fa::ReportArtifactExpectation::AsSupplied,
        )??;
    }
    Ok(artifact)
}

/// `fa export warehouse` (plan §5.7, §15; beads fa-ff6, fa-lzrn): invoke the
/// host's `fwc` connector (`snowflake`, `bigquery`, `s3`) as a supervised
/// subprocess over a verified report certificate or journal coordinate, and
/// emit the canonical `WarehouseExportReceipt` control record.
fn export_warehouse_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.switch("--with-proofs") || args.flag("--state").is_some() {
        return Err(usage(
            "--with-proofs and --state apply to ADS and SAF-T exports",
            WAREHOUSE_EXAMPLE,
        ));
    }
    for flag in [
        "--connector",
        "--destination",
        "--report",
        "--period",
        "--as-of",
        "--as-known-at",
        "--known-at",
        "--out",
    ] {
        if args.flag_all(flag).len() > 1 {
            return Err(usage(
                format!("export warehouse takes only one {flag}"),
                WAREHOUSE_EXAMPLE,
            ));
        }
    }
    let connector_raw = args.require("--connector", "snowflake|bigquery|s3")?;
    let connector = fa_formats::fwc::WarehouseConnector::parse(connector_raw)
        .map_err(|e| usage(format!("--connector: {e}"), WAREHOUSE_EXAMPLE))?;
    let destination = args.flag("--destination").unwrap_or(connector.as_str());
    if destination.trim().is_empty() {
        return Err(usage("--destination must not be empty", WAREHOUSE_EXAMPLE));
    }
    let output = args.flag("--out");
    if let Some(path) = output {
        if path.is_empty() || path == "-" {
            return Err(usage(
                "--out names a new file for the warehouse export receipt; - is not an output path",
                "omit --out to receive the receipt inline",
            ));
        }
        if ctx.files.resolve(path).exists() {
            return Err(usage(
                format!("output file {path} already exists; an existing path is never overwritten"),
                "choose a new --out path",
            ));
        }
    }
    let capability = ctx.capability(args, &["read", "produce"])?;
    for op in [Op::Read, Op::Produce] {
        fa_policy::require(
            &capability,
            op,
            "exporting a certified report to a warehouse",
        )
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    }
    let report_arg = args.flag("--report");
    if report_arg.is_some()
        && (args.flag("--period").is_some()
            || args.flag("--as-of").is_some()
            || args.flag("--as-known-at").is_some()
            || args.flag("--known-at").is_some())
    {
        return Err(usage(
            "--report carries its own certified coordinate; do not combine it with --period, --as-of, or --as-known-at",
            WAREHOUSE_EXAMPLE,
        ));
    }
    let selection = if report_arg.is_none() {
        Some(match (args.flag("--period"), args.flag("--as-of")) {
            (Some(code), None) => fa::TrialBalanceSelection::Periods(vec![code.to_string()]),
            (None, Some(date)) => fa::TrialBalanceSelection::AsOf(
                DateDay::parse(date)
                    .map_err(|e| usage(format!("--as-of: {e}"), "--as-of YYYY-MM-DD"))?,
            ),
            _ => {
                return Err(usage(
                    "export warehouse needs --report <certificate> or one of --period <code> or --as-of YYYY-MM-DD",
                    WAREHOUSE_EXAMPLE,
                ));
            }
        })
    } else {
        None
    };

    let principal = capability.holder();
    let mut requested = None;
    let out = &ctx.out;
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        if report_arg.is_some() {
            let _ = book.read_scope(principal, &capability)??;
        } else if let Some(selection) = &selection {
            let scope = book.read_scope(principal, &capability)??;
            let known_at = known_at_read_flag(args, book, out, &capability)?.0;
            let seq = scope.admit_report(&selection.clone().into(), known_at)??;
            if known_at.is_some() {
                reject_future_known_at(book, &capability, seq)?;
            }
            requested = Some(known_at);
        }
        Ok(())
    })?;
    let (report_bytes, cert_digest, journal) = if let Some(report_path) = report_arg {
        let cert_bytes = crate::notary::read_certificate_bytes(
            &book,
            &ctx.files,
            report_path,
            principal,
            &capability,
        )?;
        let artifact = replay_warehouse_report(&mut book, &capability, &cert_bytes)?;
        let seq = artifact.known_at();
        let through = warehouse_report_through(&book, &capability, seq)?;
        let _ = book
            .read_scope(principal, &capability)??
            .admit_report(&fa::TrialBalanceSelection::AsOf(through).into(), Some(seq))??;
        let journal = book.format_journal(&capability, through, Some(seq))??;
        (cert_bytes, *artifact.digest(), journal)
    } else if let Some(selection) = &selection {
        let requested_at = requested.flatten();
        let scope = book.read_scope(principal, &capability)??;
        let seq = scope.admit_report(&selection.clone().into(), requested_at)??;
        let through = match selection {
            fa::TrialBalanceSelection::Periods(periods) => {
                let code = &periods[0];
                let period = scope.period_at(code, Some(seq))??.ok_or_else(|| {
                    usage(
                        format!("no period `{code}` in this book at {}", seq.0),
                        "select a period recorded at the requested known-at sequence",
                    )
                })?;
                DateDay(period.end.0 - 1)
            }
            fa::TrialBalanceSelection::AsOf(day) => *day,
            fa::TrialBalanceSelection::Activity(_) => {
                return Err(Fail::Internal(
                    "an export cannot select period activity".into(),
                ));
            }
        };
        let journal = book.format_journal(&capability, through, Some(seq))??;
        let stream = fa_formats::csv_gl::write_ndjson_gl_stream(&journal)
            .map_err(|e| Fail::Internal(format!("warehouse ndjson writer: {e}")))?;
        let cert_digest = journal.coordinate.certificate_digest;
        (stream.into_bytes(), cert_digest, journal)
    } else {
        return Err(Fail::Internal(
            "warehouse export selection is missing".into(),
        ));
    };
    ctx.out.at_prefix(
        &book,
        fgdb_types::CommitSeq(journal.coordinate.known_at_seq),
    );
    let receipt = fa_formats::fwc::invoke_fwc_warehouse_export(
        std::path::Path::new("fwc"),
        connector,
        destination,
        &report_bytes,
        cert_digest,
    )
    .map_err(|err| match err {
        fa_formats::fwc::FwcSubprocessError::Environment(refusal) => Fail::Environment(format!(
            "`fwc` did not run: {}; install flywheel_connectors (`fwc` on PATH)",
            refusal.message
        )),
        fa_formats::fwc::FwcSubprocessError::Format(error) => usage(
            format!("the fwc warehouse receipt: {error}"),
            WAREHOUSE_EXAMPLE,
        ),
    })?;
    let canonical = receipt
        .canonical_bytes()
        .map_err(|e| Fail::Internal(format!("warehouse receipt encode: {e}")))?;
    let control_oid = receipt
        .control_record_digest()
        .map_err(|e| Fail::Internal(format!("warehouse control digest: {e}")))?;
    let decoded = fa_formats::fwc::WarehouseExportReceipt::decode_canonical(&canonical)
        .map_err(|e| Fail::Internal(format!("warehouse receipt decode: {e}")))?;
    debug_assert_eq!(decoded, receipt);
    let coordinate = &journal.coordinate;
    let files = vec![ExportFile {
        name: "Warehouse_Export_Receipt.toml",
        content: render_warehouse_receipt_file(&receipt, &canonical, &control_oid, coordinate),
    }];
    if let Some(path) = output {
        write_new_output_file(
            &ctx.files,
            path,
            files[0].content.as_bytes(),
            "export",
            "--out",
        )?;
    }
    let out = &ctx.out;
    out.at_prefix(&book, fgdb_types::CommitSeq(coordinate.known_at_seq));
    let listed = files_json(&files, output.is_none());
    out.event(
        "journal_exported",
        vec![
            ("format", s("warehouse")),
            (
                "effective_through",
                s(coordinate.effective_through.render()),
            ),
            ("known_at", Json::Int(i128::from(coordinate.known_at_seq))),
            ("entries", Json::Int(i128::from(coordinate.entry_count))),
            ("accounts", Json::Int(journal.accounts.len() as i128)),
            ("content_digest", s(hex(&control_oid.0))),
            (
                "certificate_digest",
                s(hex(&receipt.report_certificate_digest)),
            ),
            ("out", output.map_or(Json::Null, s)),
            ("account_scope", Json::Null),
            ("files", Json::Arr(listed)),
            ("proof", Json::Null),
        ],
        &format!(
            "exported certified report {} to warehouse {}:{} (control record {}, fwc receipt {})",
            hex(&receipt.report_certificate_digest),
            receipt.connector.as_str(),
            receipt.destination_ref,
            hex(&control_oid.0),
            hex(&receipt.fwc_receipt_hash),
        ),
    );
    Ok(())
}

fn render_warehouse_receipt_file(
    receipt: &fa_formats::fwc::WarehouseExportReceipt,
    canonical_bytes: &[u8],
    control_oid: &fa_model::Oid,
    coordinate: &fa_formats::ExportCoordinate,
) -> String {
    format!(
        "schema = \"fa.warehouse_export_receipt.v1\"\nconnector = {:?}\ndestination_ref = {:?}\nreport_digest = \"{}\"\nreport_certificate_digest = \"{}\"\npayload_document_oid = \"{}\"\nfwc_receipt_hash = \"{}\"\nrobot_schema_version = {:?}\ncontrol_record_oid = \"{}\"\ncanonical_hex = \"{}\"\neffective_through = \"{}\"\nknown_at_seq = {}\n",
        receipt.connector.as_str(),
        receipt.destination_ref,
        hex(&receipt.report_digest),
        hex(&receipt.report_certificate_digest),
        hex(&receipt.payload_document_oid.0),
        hex(&receipt.fwc_receipt_hash),
        receipt.robot_schema_version,
        hex(&control_oid.0),
        hex(canonical_bytes),
        coordinate.effective_through.render(),
        coordinate.known_at_seq,
    )
}

fn decode_hex_bytes(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for &[hi, lo] in bytes.as_chunks::<2>().0 {
        let hi = (hi as char).to_digit(16)?;
        let lo = (lo as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

/// The coordinate an export claims: where to select the book's journal
/// again, and the certificate digest its reader verified, when it verifies
/// one.
struct Claimed {
    effective_through: DateDay,
    known_at: u64,
    certificate_digest: Option<String>,
}

/// `fa verify export <format> <path>` (plan §16: export then import is the
/// identity on folds; bead fa-lzrn). The export is re-read with its
/// format's reader, and the book's journal is selected again at the
/// coordinate the export carries. What the re-read must match follows
/// registries/formats.toml:
/// - the audit standards and the CSV extract re-read to the identical
///   journal under their verified coordinate certificate;
/// - Beancount and hledger, balance-differential formats, refold to the
///   same balances;
/// - an XBRL instance re-reads its coordinate and calculation linkbase;
/// - an NDJSON stream re-reads its framing and header.
///
/// In every format each file must then be byte for byte what `fa export`
/// writes there. Nothing is written to the book.
pub(crate) fn verify_export(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let [_, _, format, path] = args.positional.as_slice() else {
        return Err(usage(
            "verify export needs the format and the exported file (the package directory for ads and part370)",
            VERIFY_EXAMPLE,
        ));
    };
    let (format, path) = (format.as_str(), path.as_str());
    if !matches!(
        format,
        "ads"
            | "saft"
            | "csv-gl"
            | "beancount"
            | "hledger"
            | "ndjson"
            | "xbrl"
            | "warehouse"
            | "part370"
    ) {
        return Err(usage(
            format!("unknown export format `{format}`"),
            VERIFY_EXAMPLE,
        ));
    }
    if format == "warehouse" {
        return verify_warehouse_export(ctx, args, path);
    }
    if format == "part370" {
        return verify_part370_export(ctx, args, path);
    }
    if format == "ads" && path == "-" {
        return Err(usage(
            "an ads export is a package directory, not stdin",
            VERIFY_EXAMPLE,
        ));
    }
    let capability = ctx.capability(args, &["read", "verify"])?;
    for op in [Op::Read, Op::Verify] {
        fa_policy::require(&capability, op, "verifying an export against the journal")
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    }
    ctx.books.admit_current_before_input(args, &capability)?;
    let contents = if format == "ads" {
        // Host-path containment admits only the named package files. Require
        // regular files even when direct mode has no configured files root.
        for name in ADS_FILES {
            let inner = format!("{path}/{name}");
            let regular = std::fs::symlink_metadata(ctx.files.resolve(&inner))
                .is_ok_and(|meta| meta.file_type().is_file());
            if !regular {
                return Err(usage(
                    format!("{inner} is not a regular file of an ads package"),
                    "pass the directory fa export ads --out wrote, with its four tables",
                ));
            }
        }
        ADS_FILES
            .iter()
            .map(|name| ctx.files.read_text(&format!("{path}/{name}")))
            .collect::<Result<Vec<_>, _>>()?
    } else {
        vec![ctx.files.read_text(path)?]
    };
    let failed = |message: String| Fail::Verification {
        message,
        detail: obj(vec![("format", s(format)), ("file", s(path))]),
        cite: Some(VERIFY_CITE.into()),
        fix: Some(VERIFY_FIX.into()),
    };
    let unread = |e: fa_formats::FormatError| {
        failed(format!(
            "the {format} export does not re-read as an fa export: {e}"
        ))
    };
    let units = fa_formats::UnitCatalog::embedded()
        .map_err(|e| Fail::Internal(format!("unit catalog: {e}")))?;
    let first = contents.first().map_or("", String::as_str);
    let parsed = match format {
        "ads" => {
            let [chart, detail, trial, certificate] = contents.as_slice() else {
                return Err(Fail::Internal("an ads package has four files".into()));
            };
            let package = fa_formats::ads::AdsPackage {
                chart_of_accounts: chart.clone(),
                gl_detail: detail.clone(),
                trial_balance: trial.clone(),
                certificate_toml: certificate.clone(),
            };
            Some(fa_formats::ads::read_ads_package(&package, &units).map_err(unread)?)
        }
        "saft" => Some(fa_formats::saft::read_saft_xml(first, &units).map_err(unread)?),
        "csv-gl" => Some(fa_formats::csv_gl::read_csv_gl(first, &units).map_err(unread)?),
        "beancount" => Some(fa_formats::beancount::read_beancount(first, &units).map_err(unread)?),
        "hledger" => Some(fa_formats::beancount::read_hledger(first, &units).map_err(unread)?),
        _ => None,
    };
    let identity = matches!(format, "ads" | "saft" | "csv-gl");
    let (claimed, reread) = match (&parsed, format) {
        (Some(journal), _) => (
            Claimed {
                effective_through: journal.coordinate.effective_through,
                known_at: journal.coordinate.known_at_seq,
                certificate_digest: identity.then(|| hex(&journal.coordinate.certificate_digest)),
            },
            if identity { "journal" } else { "balances" },
        ),
        (None, "xbrl") => {
            let (coordinate, _) =
                fa_formats::xbrl::verify_format_journal_xbrl_xml(first).map_err(unread)?;
            (
                Claimed {
                    effective_through: coordinate.effective_through,
                    known_at: coordinate.known_at_seq,
                    certificate_digest: Some(hex(&coordinate.certificate_digest)),
                },
                "coordinate",
            )
        }
        (None, _) => {
            fa_formats::csv_gl::verify_ndjson_gl_stream(first).map_err(unread)?;
            (ndjson_coordinate(first).map_err(&failed)?, "framing")
        }
    };
    let mut admitted_seq = None;
    let book = ctx.books.open_admitted_unstamped(args, |book| {
        let scope = book.read_scope(capability.holder(), &capability)??;
        let selection = fa::TrialBalanceSelection::AsOf(claimed.effective_through);
        let seq = scope.admit_report(
            &selection.into(),
            Some(fgdb_types::CommitSeq(claimed.known_at)),
        )??;
        reject_future_known_at(book, &capability, seq)?;
        admitted_seq = Some(seq);
        Ok(())
    })?;
    let seq =
        admitted_seq.ok_or_else(|| Fail::Internal("verify export selection is missing".into()))?;
    let journal = book.format_journal(&capability, claimed.effective_through, Some(seq))??;
    ctx.out.at_prefix(
        &book,
        fgdb_types::CommitSeq(journal.coordinate.known_at_seq),
    );
    let coordinate = &journal.coordinate;
    let book_digest = hex(&coordinate.certificate_digest);
    if let Some(claimed_digest) = &claimed.certificate_digest
        && *claimed_digest != book_digest
    {
        return Err(failed(format!(
            "the export's coordinate certificate {claimed_digest} is not this book's at effective_through {}, known-at {} ({book_digest}): another book's export, or an edited coordinate",
            claimed.effective_through.render(),
            claimed.known_at,
        )));
    }
    match &parsed {
        Some(again) if identity => {
            fa_formats::verify_round_trip_identity(format, &journal, again).map_err(|e| {
                failed(format!(
                    "the {format} export re-reads to a different journal than the book's at its coordinate: {e}"
                ))
            })?;
        }
        Some(again) => {
            let folded = |j: &fa_formats::FormatJournal| {
                j.fold_balances()
                    .map_err(|e| failed(format!("the {format} export does not refold: {e}")))
            };
            if folded(again)? != folded(&journal)? {
                return Err(failed(format!(
                    "the {format} export refolds to different balances than the book's at its coordinate"
                )));
            }
        }
        None => {}
    }
    // Each published profile retains its original mapping. V2 independently
    // reselects activity and both role sets from the saved journal prefix;
    // delivered role claims and activity digests are never source authority.
    let activity = if format == "xbrl"
        && fa_formats::xbrl::read_xbrl_income_attribution(first)
            .map_err(unread)?
            .is_some()
    {
        Some(book.xbrl_report_inputs(
            coordinate.effective_through,
            Some(fgdb_types::CommitSeq(coordinate.known_at_seq)),
            &capability,
        )??)
    } else {
        None
    };
    let equity = if format == "xbrl"
        && activity.is_none()
        && fa_formats::xbrl::read_xbrl_equity_attribution(first)
            .map_err(unread)?
            .is_some()
    {
        Some(xbrl_equity_attribution(&book, &journal, &capability)?)
    } else {
        None
    };
    let expected = render_files(format, &journal, equity.as_ref(), activity.as_ref())?;
    if let Some((name, line)) = first_difference(&expected, &contents) {
        return Err(failed(format!(
            "{name} differs from what fa export {format} writes at this coordinate, first at line {line}"
        )));
    }
    let legs: usize = journal.entries.iter().map(|e| e.legs.len()).sum();
    let refold = journal
        .refold_digest()
        .map_err(|e| Fail::Internal(format!("refold digest: {e}")))?;
    let out = &ctx.out;
    out.at_prefix(&book, fgdb_types::CommitSeq(coordinate.known_at_seq));
    out.effective(format!("as-of:{}", coordinate.effective_through.render()));
    if format == "saft" {
        out.warn(SAFT_PROFILE);
    }
    out.event(
        "export_verified",
        vec![
            ("format", s(format)),
            ("file", s(path)),
            (
                "effective_through",
                s(coordinate.effective_through.render()),
            ),
            ("known_at", Json::Int(i128::from(coordinate.known_at_seq))),
            ("entries", Json::Int(i128::from(coordinate.entry_count))),
            ("legs", Json::Int(legs as i128)),
            ("content_digest", s(hex(&coordinate.content_digest))),
            ("certificate_digest", s(&book_digest)),
            ("refold_digest", s(hex(&refold))),
            ("reread", s(reread)),
            ("files", Json::Arr(files_json(&expected, false))),
        ],
        &format!(
            "verified the {format} export {path}: byte for byte what fa export writes through {} at known-at {} ({} entries, {legs} legs); re-read: {reread}",
            coordinate.effective_through.render(),
            coordinate.known_at_seq,
            coordinate.entry_count,
        ),
    );
    Ok(())
}

/// The first of `found` that is not byte for byte its `expected` file,
/// with the first line (1-based) where the two part.
fn first_difference(expected: &[ExportFile], found: &[String]) -> Option<(&'static str, usize)> {
    expected
        .iter()
        .zip(found)
        .find(|(file, found)| file.content != **found)
        .map(|(file, found)| {
            let line = file
                .content
                .lines()
                .zip(found.lines())
                .position(|(a, b)| a != b)
                .unwrap_or_else(|| file.content.lines().count().min(found.lines().count()));
            (file.name, line + 1)
        })
}

const PART370_VERIFY_CITE: &str = "plan §15.6 workflow 3 (the Part 370 package reproduces each figure from the book) and its Part370_Certificate.toml (journal_certificate_digest over the journal coordinate; certificate_digest, fa.formats.fdic_part370.v1, over that coordinate, the four files and the owner aggregation)";

const PART370_REQUEST: &str = "fa verify export part370 <dir> [--expect-as-of YYYY-MM-DD] [--expect-known-at <seq>] [--expect-accounts <count>] [--expect-package <64-hex package digest>] --book <dir> --json";

/// The recipient supplies these independently. Never derive a missing
/// expectation from the submitted certificate or use one to move a read.
struct Part370Request {
    as_of: Option<DateDay>,
    known_at: Option<u64>,
    accounts: Option<u64>,
    package: Option<String>,
}

impl Part370Request {
    fn parse(args: &Args) -> Result<Self, Fail> {
        if args.flag("--period").is_some() || args.flag("--fiscal-year").is_some() {
            return Err(usage(
                "a Part 370 request selects an end-of-day date with --expect-as-of",
                PART370_REQUEST,
            ));
        }
        let once = |flag: &str| {
            if args.flag_all(flag).len() > 1 {
                return Err(usage(
                    format!("{flag} may appear only once"),
                    PART370_REQUEST,
                ));
            }
            Ok(args.flag(flag))
        };
        let number = |flag: &str, minimum: u64| {
            once(flag)?
                .map(|value| {
                    value
                        .parse::<u64>()
                        .ok()
                        .filter(|n| *n >= minimum && value.bytes().all(|b| b.is_ascii_digit()))
                        .ok_or_else(|| {
                            usage(
                                format!("{flag} needs a decimal integer of at least {minimum}"),
                                PART370_REQUEST,
                            )
                        })
                })
                .transpose()
        };
        let as_of = once("--expect-as-of")?
            .map(|date| {
                DateDay::parse(date)
                    .map_err(|e| usage(format!("--expect-as-of: {e}"), PART370_REQUEST))
            })
            .transpose()?;
        let package = once("--expect-package")?
            .map(|digest| {
                crate::cli::parse_digest(digest, "--expect-package")
                    .map(|bytes| hex(&bytes))
                    .map_err(|_| {
                        usage(
                            "--expect-package needs the 64-hex certificate_digest from a trusted part370_exported receipt",
                            PART370_REQUEST,
                        )
                    })
            })
            .transpose()?;
        Ok(Self {
            as_of,
            known_at: number("--expect-known-at", 1)?,
            accounts: number("--expect-accounts", 0)?,
            package,
        })
    }

    fn check(
        &self,
        path: &str,
        bank: &fa_formats::part370::Part370BankBook,
        reproduced: &fa_formats::part370::Part370OutputBundle,
    ) -> Result<(), Fail> {
        let fix = "obtain the export for the requested date, recorded sequence and deposit population. Compare --expect-package with certificate_digest from the independently retained part370_exported receipt";
        let mismatch = |flag: &str, actual: String| Fail::Verification {
            message: format!(
                "the replayed Part 370 package does not match {flag} (actual {actual})"
            ),
            detail: obj(vec![
                ("format", s("part370")),
                ("file", s(path)),
                ("expectation", s(flag)),
                ("actual", s(actual)),
            ]),
            cite: Some(PART370_VERIFY_CITE.into()),
            fix: Some(fix.into()),
        };
        if self
            .as_of
            .is_some_and(|date| date != reproduced.effective_date)
        {
            return Err(mismatch(
                "--expect-as-of",
                reproduced.effective_date.render(),
            ));
        }
        let seq = bank.coordinate.known_at_seq;
        if self.known_at.is_some_and(|at| at != seq) {
            return Err(mismatch("--expect-known-at", seq.to_string()));
        }
        if self
            .accounts
            .is_some_and(|n| usize::try_from(n).ok() != Some(bank.accounts.len()))
        {
            return Err(mismatch(
                "--expect-accounts",
                bank.accounts.len().to_string(),
            ));
        }
        if self
            .package
            .as_ref()
            .is_some_and(|digest| digest != &reproduced.certificate_digest_hex)
        {
            return Err(mismatch(
                "--expect-package",
                reproduced.certificate_digest_hex.clone(),
            ));
        }
        Ok(())
    }
}

/// `fa verify export part370 <dir>` (plan §15.6 workflow 3, bead
/// `fa-p370`). The package's certificate names its end-of-day effective
/// date and known-at prefix; the book's deposits, parties, balances and
/// holds are read again there, under read and verify. The package's four
/// files, owner rows and certificate digest must replay from them
/// (`verify_part370_bundle`), and each of its five files must be byte for
/// byte what `fa export part370` writes at that coordinate. Nothing is
/// written to the book.
fn verify_part370_export(ctx: &mut Ctx<'_>, args: &Args, path: &str) -> Result<(), Fail> {
    use fa_formats::part370::{Part370OrcCode, Part370OutputBundle, Part370OwnerSummaryRow};
    use fa_registry::toml::Value;
    if path == "-" {
        return Err(usage(
            "a part370 export is a package directory, not stdin",
            VERIFY_EXAMPLE,
        ));
    }
    let request = Part370Request::parse(args)?;
    let capability = ctx.capability(args, &["read", "verify"])?;
    for op in [Op::Read, Op::Verify] {
        fa_policy::require(
            &capability,
            op,
            "verifying a Part 370 package against the journal",
        )
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    }
    let who = capability.holder();
    ctx.books.admit_current_before_input(args, &capability)?;
    for name in PART370_FILES {
        let inner = format!("{path}/{name}");
        let regular = std::fs::symlink_metadata(ctx.files.resolve(&inner))
            .is_ok_and(|meta| meta.file_type().is_file());
        if !regular {
            return Err(usage(
                format!("{inner} is not a regular file of a Part 370 package"),
                "pass the directory fa export part370 --out wrote, with its five files",
            ));
        }
    }
    let contents = PART370_FILES
        .iter()
        .map(|name| ctx.files.read_text(&format!("{path}/{name}")))
        .collect::<Result<Vec<_>, _>>()?;
    let [customer, account, participant, pending, certificate] = contents.as_slice() else {
        return Err(Fail::Internal("a Part 370 package has five files".into()));
    };
    let failed = |message: String| Fail::Verification {
        message,
        detail: obj(vec![("format", s("part370")), ("file", s(path))]),
        cite: Some(PART370_VERIFY_CITE.into()),
        fix: Some(VERIFY_FIX.into()),
    };
    let document = fa_registry::toml::parse(certificate)
        .map_err(|e| failed(format!("Part370_Certificate.toml does not parse: {e}")))?;
    let text = |table: &fa_registry::toml::Table, key: &str, what: &str| {
        table
            .get(key)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| failed(format!("{what} has no string {key}")))
    };
    let root = "Part370_Certificate.toml";
    let format = text(&document.root, "format", root)?;
    if format != "fdic_part370_v1" {
        return Err(failed(format!(
            "{root} is format `{format}`, not fdic_part370_v1"
        )));
    }
    let effective_date = DateDay::parse(&text(&document.root, "effective_date", root)?)
        .map_err(|e| failed(format!("{root}'s effective_date: {e}")))?;
    let known_at = document
        .root
        .get("known_at")
        .and_then(Value::as_int)
        .and_then(|seq| u64::try_from(seq).ok())
        .ok_or_else(|| failed(format!("{root} has no known_at sequence")))?;
    let claimed_journal = text(&document.root, "journal_certificate_digest", root)?;
    let mut owners = Vec::new();
    for (n, row) in document
        .arrays
        .get("owner")
        .map_or(&[][..], Vec::as_slice)
        .iter()
        .enumerate()
    {
        let what = format!("{root}'s owner row {}", n + 1);
        let money = |key: &str| {
            fa_formats::parse_exact_decimal("fdic_part370_v1", &text(row, key, &what)?, 2)
                .map_err(|e| failed(format!("{what}: {key}: {e}")))
        };
        owners.push(Part370OwnerSummaryRow {
            cs_unique_id: text(row, "customer", &what)?,
            orc_code: Part370OrcCode::parse(&text(row, "capacity", &what)?, "capacity", &what)
                .map_err(|e| failed(e.to_string()))?,
            unit_code: text(row, "unit", &what)?,
            scale: 2,
            aggregate_balance_mantissa: money("aggregate")?,
            insured_amount_mantissa: money("insured")?,
            uninsured_amount_mantissa: money("uninsured")?,
        });
    }
    let seq = fgdb_types::CommitSeq(known_at);
    let book = ctx.books.open_admitted_unstamped(args, |book| {
        let scope = book.read_scope(who, &capability)??;
        let _ = scope.admit_whole_book(Some(seq))??;
        reject_future_known_at(book, &capability, seq)?;
        Ok(())
    })?;
    let bank = book.part370_book(effective_date, Some(seq), &capability)??;
    ctx.out.at_prefix(&book, seq);
    let coordinate = &bank.coordinate;
    let book_digest = hex(&coordinate.certificate_digest);
    if claimed_journal != book_digest {
        return Err(failed(format!(
            "the package's journal certificate {claimed_journal} is not this book's at {}, known-at {known_at} ({book_digest}): another book's package, or an edited coordinate",
            effective_date.render(),
        )));
    }
    let (reproduced, expected, _) = part370_package(&bank)?;
    let package = Part370OutputBundle {
        coordinate: coordinate.clone(),
        effective_date,
        customer_file: customer.clone(),
        account_file: account.clone(),
        account_participant_file: participant.clone(),
        pending_file: pending.clone(),
        owner_aggregations: owners,
        certificate_digest_hex: text(&document.root, "certificate_digest", root)?,
    };
    if let Err(e) = fa_formats::part370::verify_part370_bundle(&bank, &package) {
        let at = first_difference(&expected, &contents).map_or_else(String::new, |(name, line)| {
            format!("; {name} differs from what fa export part370 writes, first at line {line}")
        });
        return Err(failed(format!(
            "the Part 370 package does not replay from the book at its coordinate: {e}{at}"
        )));
    }
    // The bundle check binds the four files, the owner rows and the
    // digest; the certificate's remaining lines (book, sdia, allocation
    // law) are held to the bytes export writes.
    if let Some((name, line)) = first_difference(&expected, &contents) {
        return Err(failed(format!(
            "{name} differs from what fa export part370 writes at this coordinate, first at line {line}"
        )));
    }
    let journal = book.format_journal(&capability, effective_date, Some(seq))??;
    if journal.coordinate != *coordinate {
        return Err(Fail::Internal(
            "the Part 370 coordinate is not the journal's at the same date and prefix".into(),
        ));
    }
    request.check(path, &bank, &reproduced)?;
    let legs: usize = journal.entries.iter().map(|e| e.legs.len()).sum();
    let refold = journal
        .refold_digest()
        .map_err(|e| Fail::Internal(format!("refold digest: {e}")))?;
    let out = &ctx.out;
    out.at_prefix(&book, seq);
    out.effective(format!("as-of:{}", effective_date.render()));
    out.event(
        "export_verified",
        vec![
            ("format", s("part370")),
            ("file", s(path)),
            ("effective_through", s(effective_date.render())),
            ("known_at", Json::Int(i128::from(known_at))),
            ("entries", Json::Int(i128::from(coordinate.entry_count))),
            ("legs", Json::Int(legs as i128)),
            ("content_digest", s(hex(&coordinate.content_digest))),
            ("certificate_digest", s(&book_digest)),
            ("refold_digest", s(hex(&refold))),
            ("reread", s("package")),
            ("files", Json::Arr(files_json(&expected, false))),
        ],
        &format!(
            "verified the Part 370 package {path}: its files, owner rows and certificate replay from the book's deposits at {} (known-at {known_at}), byte for byte what fa export part370 writes",
            effective_date.render(),
        ),
    );
    Ok(())
}

/// The coordinate an NDJSON GL stream's `gl_stream_header` line claims.
fn ndjson_coordinate(stream: &str) -> Result<Claimed, String> {
    let header = stream
        .lines()
        .next()
        .and_then(|line| crate::json::parse(line).ok())
        .ok_or("the ndjson export has no JSON header line")?;
    let text = |key: &str| {
        header
            .get(key)
            .and_then(Json::as_str)
            .ok_or_else(|| format!("the ndjson header has no {key}"))
    };
    let effective_through = DateDay::parse(text("effective_through")?)
        .map_err(|e| format!("the ndjson header's effective_through: {e}"))?;
    let known_at = match header.get("known_at_seq") {
        Some(Json::Int(seq)) => u64::try_from(*seq)
            .map_err(|_| "the ndjson header's known_at_seq is not a sequence".to_string())?,
        _ => return Err("the ndjson header has no known_at_seq".into()),
    };
    Ok(Claimed {
        effective_through,
        known_at,
        certificate_digest: Some(text("certificate_digest")?.to_string()),
    })
}

fn verify_warehouse_export(ctx: &mut Ctx<'_>, args: &Args, path: &str) -> Result<(), Fail> {
    let capability = ctx.capability(args, &["read", "verify"])?;
    for op in [Op::Read, Op::Verify] {
        fa_policy::require(&capability, op, "verifying a warehouse export receipt")
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    }
    ctx.books.admit_current_before_input(args, &capability)?;
    let text = ctx.files.read_text(path)?;
    let failed = |message: String| Fail::Verification {
        message,
        detail: obj(vec![("format", s("warehouse")), ("file", s(path))]),
        cite: Some(VERIFY_CITE.into()),
        fix: Some(VERIFY_FIX.into()),
    };
    let mut canonical_hex: Option<String> = None;
    let mut control_oid_hex: Option<String> = None;
    let mut effective_through_raw: Option<String> = None;
    let mut known_at_raw: Option<u64> = None;
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let k = k.trim();
        let v = v.trim();
        match k {
            "canonical_hex" => {
                canonical_hex = Some(v.trim_matches('"').to_string());
            }
            "control_record_oid" => {
                control_oid_hex = Some(v.trim_matches('"').to_string());
            }
            "effective_through" => {
                effective_through_raw = Some(v.trim_matches('"').to_string());
            }
            "known_at_seq" => {
                known_at_raw = Some(v.parse::<u64>().map_err(|_| {
                    failed("warehouse receipt known_at_seq is not a sequence".into())
                })?);
            }
            _ => {}
        }
    }
    let canonical_hex =
        canonical_hex.ok_or_else(|| failed("warehouse receipt has no canonical_hex".into()))?;
    let canonical_bytes = decode_hex_bytes(&canonical_hex)
        .ok_or_else(|| failed("warehouse receipt canonical_hex is not valid hex".into()))?;
    let receipt = fa_formats::fwc::WarehouseExportReceipt::decode_canonical(&canonical_bytes)
        .map_err(|e| failed(format!("warehouse receipt decode: {e}")))?;
    let control_oid = receipt
        .control_record_digest()
        .map_err(|e| Fail::Internal(format!("warehouse control digest: {e}")))?;
    if control_oid_hex.as_deref() != Some(hex(&control_oid.0).as_str()) {
        return Err(failed(
            "warehouse receipt control_record_oid does not match its canonical bytes".into(),
        ));
    }
    let effective_through = DateDay::parse(
        effective_through_raw
            .as_deref()
            .ok_or_else(|| failed("warehouse receipt has no effective_through".into()))?,
    )
    .map_err(|e| failed(format!("warehouse receipt effective_through: {e}")))?;
    let known_at =
        known_at_raw.ok_or_else(|| failed("warehouse receipt has no known_at_seq".into()))?;
    let mut admitted_seq = None;
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        let scope = book.read_scope(capability.holder(), &capability)??;
        let selection = fa::TrialBalanceSelection::AsOf(effective_through);
        let seq =
            scope.admit_report(&selection.into(), Some(fgdb_types::CommitSeq(known_at)))??;
        reject_future_known_at(book, &capability, seq)?;
        admitted_seq = Some(seq);
        Ok(())
    })?;
    let seq = admitted_seq
        .ok_or_else(|| Fail::Internal("verify warehouse export selection is missing".into()))?;
    let journal = book.format_journal(&capability, effective_through, Some(seq))??;
    ctx.out.at_prefix(
        &book,
        fgdb_types::CommitSeq(journal.coordinate.known_at_seq),
    );
    let expected_report_digest = if receipt.report_certificate_digest
        == journal.coordinate.certificate_digest
    {
        let stream = fa_formats::csv_gl::write_ndjson_gl_stream(&journal)
            .map_err(|e| Fail::Internal(format!("warehouse ndjson writer: {e}")))?;
        fa_formats::fwc::compute_warehouse_report_digest(stream.as_bytes())
    } else {
        let cert_bytes = book
            .read_report_artifact(
                capability.holder(),
                &capability,
                &receipt.report_certificate_digest,
            )??
            .canonical_bytes()?;
        let artifact = replay_warehouse_report(&mut book, &capability, &cert_bytes)?;
        if artifact.known_at() != seq {
            return Err(failed(format!(
                "warehouse receipt known_at_seq {} does not match its certified report's known_at {}",
                seq.0,
                artifact.known_at().0,
            )));
        }
        let expected_through = warehouse_report_through(&book, &capability, seq)?;
        if effective_through != expected_through {
            return Err(failed(format!(
                "warehouse receipt effective_through {} does not match its certified report's coordinate {}",
                effective_through.render(),
                expected_through.render(),
            )));
        }
        fa_formats::fwc::compute_warehouse_report_digest(&cert_bytes)
    };
    if receipt.report_digest != expected_report_digest {
        return Err(failed(
            "warehouse receipt report_digest does not match the replayed report bytes".into(),
        ));
    }
    let expected = render_warehouse_receipt_file(
        &receipt,
        &canonical_bytes,
        &control_oid,
        &journal.coordinate,
    );
    if expected != text {
        return Err(failed(
            "warehouse receipt file differs from the canonical receipt at its coordinate".into(),
        ));
    }
    let expected_files = vec![ExportFile {
        name: "Warehouse_Export_Receipt.toml",
        content: expected,
    }];
    let legs: usize = journal.entries.iter().map(|e| e.legs.len()).sum();
    let refold = journal
        .refold_digest()
        .map_err(|e| Fail::Internal(format!("refold digest: {e}")))?;
    let coordinate = &journal.coordinate;
    let out = &ctx.out;
    out.at_prefix(&book, fgdb_types::CommitSeq(coordinate.known_at_seq));
    out.event(
        "export_verified",
        vec![
            ("format", s("warehouse")),
            ("file", s(path)),
            (
                "effective_through",
                s(coordinate.effective_through.render()),
            ),
            ("known_at", Json::Int(i128::from(coordinate.known_at_seq))),
            ("entries", Json::Int(i128::from(coordinate.entry_count))),
            ("legs", Json::Int(legs as i128)),
            ("content_digest", s(hex(&control_oid.0))),
            (
                "certificate_digest",
                s(hex(&receipt.report_certificate_digest)),
            ),
            ("refold_digest", s(hex(&refold))),
            ("reread", s("receipt")),
            ("files", Json::Arr(files_json(&expected_files, false))),
        ],
        &format!(
            "verified the warehouse export receipt {path} for {}:{} (control record {})",
            receipt.connector.as_str(),
            receipt.destination_ref,
            hex(&control_oid.0),
        ),
    );
    Ok(())
}
