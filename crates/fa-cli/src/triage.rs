//! The mega-commands (plan §15.3 "Mega-commands", the agent Polish Bar;
//! bead fa-12x slice 2): one call answers "what is wrong, and what do I run
//! next". Ported from JadePeak's fa-12x slice 2 WIP (3a37d3c) onto the
//! RECON-2 integration tree.
//!
//! `fa doctor` checks what a book needs from its environment: the embedded
//! registries, the book directory, its key file, the writer lease and the
//! daemon, that the book opens, and that its derived state (registers,
//! limit availability, the entry accumulator) still equals the journal's
//! refold. Every check names its status and, when it is not ok, the exact
//! fix. The exit code is the verdict: 0 only when no check failed; otherwise
//! the report is followed by one `error` line whose class is the first
//! failing check's (foundation, environment, or verification).
//!
//! `fa triage` summarises a book's state and puts the commands an agent
//! should run next into the envelope's `next_actions`, computed from that
//! state. Without a running fad it reads the book directly and says
//! `daemon: absent`.

use std::path::Path;

use crate::args::Args;
use crate::cli::{Ctx, Fail};
use crate::json::{Json, obj, s};
use crate::lease::Lease;
use crate::recurring::scheduled::{self, Item as Scheduled, Stage};
use crate::verbs;
use fa::Book;
use fa_model::EntryClass;
use fa_time::{PeriodKind, PeriodState};

/// One step an agent should run next: the command and why.
struct NextStep {
    command: String,
    why: String,
    /// The command writes the book: never offered to an Agent profile.
    writes: bool,
    /// For an Agent, the draft that takes this write instead (plan §15.2:
    /// an agent works on a draft a Human promotes): its name and the
    /// `fa draft plan` the agent runs into it.
    draft: Option<(&'static str, &'static str)>,
}

/// A check's outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Status {
    Ok,
    Warn,
    Fail,
    /// Not checked: what it needs (an open book) is missing.
    Skipped,
}

impl Status {
    fn name(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warn => "warn",
            Self::Fail => "fail",
            Self::Skipped => "skipped",
        }
    }
}

/// The exit class a failed check maps to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class {
    Foundation,
    Environment,
    Verification,
}

struct Check {
    name: &'static str,
    status: Status,
    detail: String,
    fix: Option<String>,
    /// The one command to run next, when a single command is the remedy.
    command: Option<String>,
    /// `command` writes the book (a repair), rather than reading it.
    repairs: bool,
    class: Class,
}

impl Check {
    fn ok(name: &'static str, class: Class, detail: impl Into<String>) -> Self {
        Self {
            name,
            status: Status::Ok,
            detail: detail.into(),
            fix: None,
            command: None,
            repairs: false,
            class,
        }
    }

    fn not_ok(
        name: &'static str,
        class: Class,
        status: Status,
        detail: impl Into<String>,
        fix: impl Into<String>,
    ) -> Self {
        Self {
            name,
            status,
            detail: detail.into(),
            fix: Some(fix.into()),
            command: None,
            repairs: false,
            class,
        }
    }

    /// The command that reads further (a verification or a preview).
    fn with_command(mut self, command: impl Into<String>) -> Self {
        self.command = Some(command.into());
        self
    }

    /// The command that repairs what the check found: it writes the book.
    fn with_repair(mut self, command: impl Into<String>) -> Self {
        self.repairs = true;
        self.with_command(command)
    }

    fn skipped(name: &'static str, class: Class, why: &str) -> Self {
        Self {
            name,
            status: Status::Skipped,
            detail: why.to_string(),
            fix: None,
            command: None,
            repairs: false,
            class,
        }
    }

    fn json(&self) -> Json {
        obj(vec![
            ("name", s(self.name)),
            ("status", s(self.status.name())),
            ("detail", s(&self.detail)),
            ("fix", self.fix.as_ref().map_or(Json::Null, s)),
        ])
    }
}

/// What a failure says, whatever its kind.
pub(crate) fn describe(fail: &Fail) -> String {
    match fail {
        Fail::Usage(e) => format!("{} (fix: {})", e.message, e.fix),
        Fail::Refusal(r) => format!("{}: {}", r.code, r.message),
        Fail::RefusalDetail(boxed) => format!("{}: {}", boxed.0.code, boxed.0.message),
        Fail::Book(e) => e.to_string(),
        Fail::Verification { message, .. } => message.clone(),
        Fail::Internal(m)
        | Fail::Io(m)
        | Fail::Environment(m)
        | Fail::Unanswered { message: m, .. } => m.clone(),
    }
}

/// Every registry this build embeds parses and agrees with the others.
fn registries() -> Check {
    let mut problems: Vec<String> = Vec::new();
    if let Err(e) = verbs::registry() {
        problems.push(format!("verbs.toml: {e}"));
    }
    match fa_registry::Registries::embedded() {
        Err(e) => problems.push(e.to_string()),
        Ok(r) => {
            if let Err(e) =
                fa_registry::sod_policy::SodPolicy::embedded(&r.entry_classes, &r.admissibility)
            {
                problems.push(e.to_string());
            }
        }
    }
    if let Err(e) = fa_registry::evidence_policy::EvidencePolicy::embedded() {
        problems.push(e.to_string());
    }
    if let Err(e) = fa_registry::reason_codes::ReasonCodes::embedded() {
        problems.push(e.to_string());
    }
    if let Err(e) = fa_registry::refusal_catalog::RefusalCatalog::embedded() {
        problems.push(e.to_string());
    }
    if problems.is_empty() {
        Check::ok(
            "registries",
            Class::Foundation,
            format!(
                "verbs, exit codes, entry classes, admissibility, units, rounding laws, symbols, SoD and evidence policy, reason codes and the refusal catalog all parse and agree (robot envelope v{})",
                verbs::ENVELOPE_VERSION
            ),
        )
    } else {
        Check::not_ok(
            "registries",
            Class::Foundation,
            Status::Fail,
            problems.join("; "),
            "this build's embedded registries are inconsistent: rebuild fa from a tree whose `scripts/check.sh` passes",
        )
    }
}

/// The key file exists, is private to its owner, and is not directly readable
/// by an Agent-profile process (`fa-z46b`).
fn key_file(path: &Path, capability: &fa_policy::Capability, held: bool) -> Check {
    if std::fs::symlink_metadata(path).is_err() {
        return Check::not_ok(
            "keys",
            Class::Environment,
            Status::Fail,
            format!("no key file at {}", path.display()),
            "pass --keys <file> naming the book's key file (fa book create writes <dir>/book.keys)",
        );
    }
    if let Err(error) = fa::book::BookKeys::check_permissions(path) {
        let fix = error
            .refusal()
            .map_or_else(|| format!("chmod 600 {}", path.display()), |r| r.fix);
        return Check::not_ok(
            "keys",
            Class::Environment,
            Status::Fail,
            error.to_string(),
            fix,
        );
    }
    if capability.profile() == fa_policy::Profile::Agent
        && !held
        && std::fs::File::open(path).is_ok()
    {
        return Check::not_ok(
            "keys",
            Class::Environment,
            Status::Warn,
            format!(
                "{} is directly readable by this Agent-profile process: an agent with read access to book.keys can sign checkpoints and bypass host isolation (fa-z46b)",
                path.display()
            ),
            format!(
                "run fad under a dedicated book-owner OS account with {} chmod 600 and connect the agent via --via fad --token <file> without filesystem read access to book.keys",
                path.display()
            ),
        );
    }
    Check::ok(
        "keys",
        Class::Environment,
        format!("{} is private to its owner", path.display()),
    )
}

/// Who holds the book's writer lease, and whether a fad serves it.
fn writer_lease(dir: &Path, held: bool) -> Check {
    if held {
        return Check::ok(
            "writer_lease",
            Class::Environment,
            "held by the fad answering this command",
        );
    }
    let Ok(reg) = verbs::registry() else {
        return Check::skipped("writer_lease", Class::Environment, "no registry");
    };
    match Lease::holder(dir, &reg.daemon.lease) {
        None => Check::ok(
            "writer_lease",
            Class::Environment,
            "free: no fad serves the book; commands open it directly",
        ),
        // A direct `fa` command holds the lease for its own duration.
        Some(holder) if holder == own_note() => Check::ok(
            "writer_lease",
            Class::Environment,
            "held by this command for its duration; no fad serves the book",
        ),
        Some(holder) => Check::not_ok(
            "writer_lease",
            Class::Environment,
            Status::Warn,
            format!("held by: {holder}"),
            format!(
                "`fa` routes through a serving fad by itself; see `fad status --book {}`",
                dir.display()
            ),
        ),
    }
}

/// The lease note a direct `fa` command writes for itself (`entry`).
fn own_note() -> String {
    format!("fa pid={}", std::process::id())
}

/// Larger files are not key files: a key file is one line of 64 hex
/// characters.
const KEY_FILE_MAX_BYTES: u64 = 4096;

/// A connector key the book enrols, stored beside the agent's token file
/// (fa-unfy). Whoever can read the token can usually read that folder, sign
/// the connector's statements and have them graded `Connector`, cited without
/// review. `None` when this session has no token file: the book's owner runs
/// it, or fad answers it and the caller's files are not visible here.
fn connector_keys(
    book: &mut Book,
    capability: &fa_policy::Capability,
    token_file: Option<&Path>,
) -> Option<Check> {
    const NAME: &str = "connector_keys";
    let token_file = token_file?;
    let folder = token_file.parent()?;
    let connector = fa_journal::witness_policy::KeyPurpose::Connector.bit();
    let enrolled: Vec<(String, [u8; 32])> = match book.current_witness_policy(capability) {
        Ok(Ok(active)) => active
            .iter()
            .flat_map(|active| &active.record.anchors)
            .filter(|anchor| anchor.purposes & connector != 0)
            .map(|anchor| {
                let name = anchor.connector_scope.as_ref().map_or_else(
                    || anchor.label.clone(),
                    |scope| scope.connector_name.clone(),
                );
                (name, anchor.public_key)
            })
            .collect(),
        Ok(Err(refusal)) => {
            return Some(Check::skipped(NAME, Class::Environment, &refusal.message));
        }
        Err(e) => return Some(Check::skipped(NAME, Class::Environment, &e.to_string())),
    };
    if enrolled.is_empty() {
        return Some(Check::ok(
            NAME,
            Class::Environment,
            "the witness policy in force enrols no connector key",
        ));
    }
    let entries = match std::fs::read_dir(folder) {
        Ok(entries) => entries,
        Err(e) => {
            return Some(Check::skipped(
                NAME,
                Class::Environment,
                &format!("cannot list {}, the token's folder: {e}", folder.display()),
            ));
        }
    };
    let mut found = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        // Not followed: a link may point out of the folder.
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_file() || meta.len() > KEY_FILE_MAX_BYTES || path == token_file {
            continue;
        }
        let Some(seed) = std::fs::read_to_string(&path)
            .ok()
            .and_then(|text| crate::notary::key_file_seed(&text))
        else {
            continue;
        };
        let public = fa::SigningKey::from_seed(&seed).public_key();
        for (name, key) in &enrolled {
            // ubs:ignore[rust.security.constant-time-compare] — two public keys; nothing secret is compared.
            if public == *key {
                found.push(format!(
                    "{} holds the private key of connector {name} (key {}…)",
                    path.display(),
                    crate::cli::hex(&key[..8])
                ));
            }
        }
    }
    found.sort();
    Some(if found.is_empty() {
        Check::ok(
            NAME,
            Class::Environment,
            format!(
                "{} enrolled connector key(s), none stored beside the token {}",
                enrolled.len(),
                token_file.display()
            ),
        )
    } else {
        Check::not_ok(
            NAME,
            Class::Environment,
            Status::Warn,
            format!(
                "{}, in the folder of the token {}: whoever can read the token can sign that connector's statements, and their Connector grade proves nothing",
                found.join("; "),
                token_file.display()
            ),
            "keep a connector's key under its own OS account or process, where no agent can read it, then enrol a new key with fa checkpoint policy-set: this one may have been read",
        )
    })
}

/// One materialized period's register cache against the journal: how far
/// its watermark trails the journal (plan §15.3 `register_watermark_lag`).
struct RegisterLag {
    period: String,
    cache_status: &'static str,
    verified_through: Option<u64>,
    lag_entries: usize,
}

impl RegisterLag {
    fn json(&self) -> Json {
        obj(vec![
            ("period", s(&self.period)),
            ("cache_status", s(self.cache_status)),
            (
                "verified_through",
                self.verified_through
                    .map_or(Json::Null, |seq| Json::Int(i128::from(seq))),
            ),
            ("lag_entries", Json::Int(self.lag_entries as i128)),
        ])
    }
}

/// The book's symbol table is this release's, or an earlier form of it
/// (plan §4.1 "Symbols"). Every other command works without it, so only a
/// refused certificate would show the difference.
fn symbols(book: &mut Book, capability: &fa_policy::Capability) -> Check {
    let known = match book.knows_symbol_table(capability) {
        Ok(Ok(known)) => known,
        Ok(Err(refusal)) => {
            return Check::skipped("symbols", Class::Environment, &refusal.message);
        }
        Err(error) => {
            return Check::not_ok(
                "symbols",
                Class::Foundation,
                Status::Fail,
                error.to_string(),
                "fa book info --json repeats the error",
            );
        }
    };
    if known {
        return Check::ok(
            "symbols",
            Class::Environment,
            "this release knows the symbol table the book was created with",
        );
    }
    Check::not_ok(
        "symbols",
        Class::Environment,
        Status::Fail,
        "this release does not know the symbol table the book was created with, so it can't certify or replay a report of this book",
        "use the newest fa release; if this is the newest, report it as a bug, because every release must know the books of the earlier ones",
    )
}

/// The derived state still equals the journal's refold: the checks, and the
/// watermark lag of every materialized period's register cache (read in the
/// same pass).
fn derived_state(
    book: &mut Book,
    capability: &fa_policy::Capability,
) -> (Vec<Check>, Vec<RegisterLag>) {
    let mut checks = Vec::new();
    let mut lag = Vec::new();
    // Registers: every period with materialized cells.
    let registers = (|| -> Result<Check, fa::book::BookError> {
        let mut checked = 0usize;
        let mut drifted: Vec<String> = Vec::new();
        // A verified cache with journal entries after its basis is lag, not
        // drift: green, and advanced by `fa registers advance`.
        let mut lagging: Vec<(String, usize)> = Vec::new();
        let periods = match book.periods(capability)? {
            Ok(periods) => periods,
            Err(r) => {
                return Ok(Check::not_ok(
                    "registers",
                    Class::Verification,
                    Status::Fail,
                    format!("{}: {}", r.code, r.message),
                    "fa verify registers --json",
                ));
            }
        };
        let codes: Vec<&str> = periods.iter().map(|p| p.code.as_str()).collect();
        let verifications = match book.verify_registers_each(capability, &codes)? {
            Ok(verifications) => verifications,
            Err(r) => {
                return Ok(Check::not_ok(
                    "registers",
                    Class::Verification,
                    Status::Fail,
                    format!("{}: {}", r.code, r.message),
                    "fa verify registers --json",
                ));
            }
        };
        for (p, v) in periods.iter().zip(verifications) {
            let v = v?;
            let materialized = v.stored_digest.is_some()
                || v.drift
                    .iter()
                    .chain(&v.pending_drift)
                    .any(|d| d.stored.is_some());
            if materialized {
                lag.push(RegisterLag {
                    period: p.code.clone(),
                    cache_status: match v.cache_status {
                        fa_registers::CacheStatus::Uninitialized => "uninitialized",
                        fa_registers::CacheStatus::Verified => "verified",
                        fa_registers::CacheStatus::Corrupt => "corrupt",
                    },
                    verified_through: v.verified_through.map(|seq| seq.0),
                    lag_entries: v.lag_entries,
                });
                checked += 1;
                if !v.is_green() {
                    drifted.push(p.code.clone());
                } else if v.stale {
                    lagging.push((p.code.clone(), v.lag_entries));
                }
            }
        }
        Ok(match drifted.first() {
            None if !lagging.is_empty() => {
                let first = lagging[0].0.clone();
                Check::not_ok(
                    "registers",
                    Class::Verification,
                    Status::Warn,
                    format!(
                        "{} materialized period(s) equal the refold of their basis; behind the journal: {}",
                        checked,
                        lagging
                            .iter()
                            .map(|(code, n)| format!("{code} ({n} entries)"))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                    format!("fa registers advance --period {first} --json folds the unread entries in"),
                )
                .with_repair(format!("fa registers advance --period {first} --json"))
            }
            None => Check::ok(
                "registers",
                Class::Verification,
                format!("{checked} materialized period(s) equal the journal's refold"),
            ),
            Some(first) => Check::not_ok(
                "registers",
                Class::Verification,
                Status::Fail,
                format!(
                    "stored cells differ from the refold in {}",
                    drifted.join(", ")
                ),
                format!(
                    "fa verify registers --period {first} --json shows the cells; fa registers materialize --period {first} --yes rebuilds them"
                ),
            )
            .with_repair(format!("fa registers materialize --period {first} --yes --json")),
        })
    })();
    checks.push(registers.unwrap_or_else(|e| {
        Check::not_ok(
            "registers",
            Class::Verification,
            Status::Fail,
            e.to_string(),
            "fa verify registers --json",
        )
    }));
    // Leg mirrors and projection edges at HEAD (FA-INV-16). The repair is a
    // previewed, confirmed recovery from the journal, never this check's.
    checks.push(match book.verify_projections(capability, None) {
        Ok(Ok(v)) if v.is_green() => Check::ok(
            "projections",
            Class::Verification,
            format!(
                "{} legs and {} projection edges equal their entry payloads",
                v.legs_checked, v.edges_checked
            ),
        ),
        Ok(Ok(v)) => Check::not_ok(
            "projections",
            Class::Verification,
            Status::Fail,
            format!(
                "{} leg projection finding(s) differ from the entry payloads",
                v.drift.len()
            ),
            "fa verify projections --json lists them; fa recover projections --dry-run --json previews the repair from the journal",
        )
        .with_command("fa recover projections --dry-run --json"),
        Ok(Err(r)) => Check::not_ok(
            "projections",
            Class::Verification,
            Status::Fail,
            format!("{}: {}", r.code, r.message),
            "fa verify projections --json",
        ),
        Err(e) => Check::not_ok(
            "projections",
            Class::Verification,
            Status::Fail,
            e.to_string(),
            "fa verify projections --json",
        ),
    });
    // Fixed-asset register-to-ledger tie-out (`fa-r8zg.40`): catch hand-posted
    // asset sales or retirements that leave the schedule and ledger out of sync.
    checks.push(match book.reconcile_asset_register(None, capability) {
        Ok(Ok(rec)) if rec.tied() => Check::ok(
            "assets",
            Class::Verification,
            format!(
                "{} scheduled asset(s) tie to ledger ({} unscheduled asset account(s))",
                rec.schedules.len(),
                rec.unscheduled_assets.len()
            ),
        ),
        Ok(Ok(rec)) => {
            let summary = rec
                .differences
                .iter()
                .map(|d| d.detail.as_str())
                .collect::<Vec<_>>()
                .join("; ");
            Check::not_ok(
                "assets",
                Class::Verification,
                Status::Fail,
                format!(
                    "{} fixed-asset register difference(s) vs ledger: {summary}",
                    rec.differences.len()
                ),
                "fa verify assets --json shows each scheduled-vs-ledger difference",
            )
            .with_command("fa verify assets --json")
        }
        Ok(Err(r)) => Check::not_ok(
            "assets",
            Class::Verification,
            Status::Fail,
            format!("{}: {}", r.code, r.message),
            "fa verify assets --json",
        ),
        Err(e) => Check::not_ok(
            "assets",
            Class::Verification,
            Status::Fail,
            e.to_string(),
            "fa verify assets --json",
        ),
    });
    checks.push(match book.verify_availability(capability) {
        Ok(Ok(v)) if v.drift.is_empty() => Check::ok(
            "availability",
            Class::Verification,
            format!(
                "{} limited account(s), {} cell(s) equal the refold",
                v.accounts_checked, v.cells_checked
            ),
        ),
        Ok(Ok(v)) => Check::not_ok(
            "availability",
            Class::Verification,
            Status::Fail,
            format!("{} limit cell(s) differ from the refold", v.drift.len()),
            "fa verify availability --json lists them",
        )
        .with_command("fa verify availability --json"),
        Ok(Err(r)) => Check::not_ok(
            "availability",
            Class::Verification,
            Status::Fail,
            format!("{}: {}", r.code, r.message),
            "fa verify availability --json",
        ),
        Err(e) => Check::not_ok(
            "availability",
            Class::Verification,
            Status::Fail,
            e.to_string(),
            "fa verify availability --json",
        ),
    });
    checks.push(match book.verify_accumulator(capability) {
        Ok(Ok(v)) if v.is_green() => Check::ok(
            "accumulator",
            Class::Verification,
            if v.states.is_empty() {
                "no checkpoints yet (fa checkpoint create --grant witness)".to_string()
            } else {
                format!(
                    "{} checkpoint(s) and their signatures recompute from the journal and the book's key",
                    v.states.len()
                )
            },
        ),
        Ok(Ok(v)) => Check::not_ok(
            "accumulator",
            Class::Verification,
            Status::Fail,
            v.broken.unwrap_or_else(|| {
                format!(
                    "{} state finding(s), {} unchained state(s)",
                    v.states.iter().filter(|st| st.finding.is_some()).count(),
                    v.unchained.len()
                )
            }),
            "fa verify accumulator --json shows the findings",
        )
        .with_command("fa verify accumulator --json"),
        Ok(Err(r)) => Check::not_ok(
            "accumulator",
            Class::Verification,
            Status::Fail,
            format!("{}: {}", r.code, r.message),
            "fa verify accumulator --json",
        ),
        Err(e) => Check::not_ok(
            "accumulator",
            Class::Verification,
            Status::Fail,
            e.to_string(),
            "fa verify accumulator --json",
        ),
    });
    (checks, lag)
}

/// `fa doctor`: every check, then the verdict.
pub(crate) fn doctor_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if let Some(extra) = args.positional.get(1) {
        return Err(crate::cli::usage(
            format!("unexpected argument `{extra}`"),
            "fa doctor --book <dir> --json",
        ));
    }
    let capability = ctx.capability(args, &["read"])?;
    fa_policy::require(&capability, fa_policy::Op::Read, "diagnosing the book")
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    let mut checks = vec![registries()];
    let held = ctx.books.is_held();
    match ctx.books.locate(args) {
        Err(_) => {
            checks.push(Check::not_ok(
                "book_dir",
                Class::Environment,
                Status::Fail,
                "no book directory named",
                "--book <dir> (or export FA_BOOK=<dir>); a new book: fa book create --name <name> --book <dir> --time-zone UTC",
            ));
            for name in ["keys", "writer_lease", "book"] {
                checks.push(Check::skipped(
                    name,
                    Class::Environment,
                    "no book directory",
                ));
            }
        }
        Ok((dir, _)) if !dir.is_dir() => {
            checks.push(Check::not_ok(
                "book_dir",
                Class::Environment,
                Status::Fail,
                format!("no directory at {}", dir.display()),
                format!(
                    "fa book create --name <name> --book {} --time-zone UTC",
                    dir.display()
                ),
            ));
            for name in ["keys", "writer_lease", "book"] {
                checks.push(Check::skipped(
                    name,
                    Class::Environment,
                    "no book directory",
                ));
            }
        }
        Ok((dir, keys)) => {
            checks.push(Check::ok(
                "book_dir",
                Class::Environment,
                dir.display().to_string(),
            ));
            let keys_check = key_file(&keys, &capability, held);
            if keys_check.status == Status::Warn {
                ctx.out.warn(format!("keys: {}", keys_check.detail));
            }
            checks.push(keys_check);
            checks.push(writer_lease(&dir, held));
            // Taken first: the open book borrows the context.
            let token_file = ctx
                .authority()
                .filter(|_| !ctx.routed_through_daemon())
                .and_then(crate::authority::LaunchAuthority::token_file)
                .map(Path::to_path_buf);
            match ctx.books.open_admitted(args, |book| {
                crate::cli::admit_whole_book_read(book, &capability, &[], "diagnosing the book")
            }) {
                Err(Fail::Refusal(refusal)) if refusal.exit == fa_journal::exit::SAFETY => {
                    return Err(Fail::Refusal(refusal));
                }
                Err(fail) => {
                    checks.push(Check::not_ok(
                        "book",
                        Class::Environment,
                        Status::Fail,
                        describe(&fail),
                        "check --book and --keys; `fa book info --json` repeats the error",
                    ));
                    checks.push(Check::skipped(
                        "symbols",
                        Class::Environment,
                        "the book did not open",
                    ));
                    for name in [
                        "registers",
                        "projections",
                        "assets",
                        "availability",
                        "accumulator",
                    ] {
                        checks.push(Check::skipped(
                            name,
                            Class::Verification,
                            "the book did not open",
                        ));
                    }
                }
                Ok(mut book) => {
                    let head = book
                        .head(&capability)
                        .ok()
                        .and_then(Result::ok)
                        .map(|h| h.0)
                        .unwrap_or_default();
                    let periods = book
                        .periods(&capability)
                        .ok()
                        .and_then(Result::ok)
                        .map(|p| p.len())
                        .unwrap_or_default();
                    let accounts = book
                        .accounts(&capability)
                        .ok()
                        .and_then(Result::ok)
                        .map(|a| a.len())
                        .unwrap_or_default();
                    checks.push(Check::ok(
                        "book",
                        Class::Environment,
                        format!(
                            "book {} opens at head {head}: {periods} period(s), {accounts} account(s)",
                            book.context().book_id.to_hex()
                        ),
                    ));
                    checks.push(symbols(&mut book, &capability));
                    checks.extend(derived_state(&mut book, &capability).0);
                    match book.audit_unsupported_unit_cutovers(&capability) {
                        Ok(Ok(findings)) if !findings.is_empty() => {
                            let summary = findings
                                .iter()
                                .map(|f| format!("{} [{}]: {}", f.unit_code, f.condition, f.detail))
                                .collect::<Vec<_>>()
                                .join("; ");
                            checks.push(Check::not_ok(
                                "unit_evolution",
                                Class::Verification,
                                Status::Fail,
                                format!(
                                    "book has {} unsupported unit precision cutover finding(s): {summary}",
                                    findings.len()
                                ),
                                "this book ran an unsupported unit cutover before unit-lineage support landed; inspect with `fa unit list --json`",
                            ));
                        }
                        Ok(Ok(_)) => {}
                        Ok(Err(r)) => checks.push(Check::not_ok(
                            "unit_evolution",
                            Class::Verification,
                            Status::Fail,
                            format!("{}: {}", r.code, r.message),
                            "fa unit list --json",
                        )),
                        Err(e) => checks.push(Check::not_ok(
                            "unit_evolution",
                            Class::Verification,
                            Status::Fail,
                            e.to_string(),
                            "fa unit list --json",
                        )),
                    }
                    if let Some(check) =
                        connector_keys(&mut book, &capability, token_file.as_deref())
                    {
                        if check.status == Status::Warn {
                            ctx.out.warn(format!("connector_keys: {}", check.detail));
                        }
                        checks.push(check);
                    }
                }
            }
        }
    }
    let healthy = checks.iter().all(|c| c.status != Status::Fail);
    let mut text = String::new();
    for c in &checks {
        text.push_str(&format!(
            "{:<8} {:<13} {}\n",
            c.status.name(),
            c.name,
            c.detail
        ));
        if let Some(fix) = &c.fix {
            text.push_str(&format!("{:<22} fix: {fix}\n", ""));
        }
    }
    text.push_str(if healthy {
        "healthy\n"
    } else {
        "NOT healthy: do the first fix above\n"
    });
    ctx.out.event(
        "doctor",
        vec![
            ("healthy", Json::Bool(healthy)),
            (
                "checks",
                Json::Arr(checks.iter().map(Check::json).collect()),
            ),
        ],
        text.trim_end(),
    );
    match checks.iter().find(|c| c.status == Status::Fail) {
        None => Ok(()),
        Some(first) => {
            if first.name == "keys"
                && let Ok((_, keys)) = ctx.books.locate(args)
                && let Err(error) = fa::book::BookKeys::check_permissions(&keys)
                && let Some(refusal) = error.refusal()
            {
                return Err(Fail::Refusal(refusal));
            }
            let message = format!("doctor: {} failed: {}", first.name, first.detail);
            let fix = first.command.clone().map_or_else(
                || {
                    first
                        .fix
                        .clone()
                        .unwrap_or_else(|| "see the checks above".to_string())
                },
                |c| format!("`{c}`"),
            );
            Err(match first.class {
                Class::Foundation => Fail::Internal(format!("{message}; fix: {fix}")),
                Class::Environment => Fail::Environment(format!("{message}; fix: {fix}")),
                Class::Verification => Fail::Verification {
                    message,
                    detail: first.json(),
                    cite: None,
                    fix: Some(fix),
                },
            })
        }
    }
}

/// What `fa triage` and `fa next` read from a book: its state, and the
/// commands to run next, most urgent first.
struct Survey {
    book_id: String,
    daemon: String,
    periods: usize,
    by_state: Vec<(String, i128)>,
    open: Vec<String>,
    accounts: usize,
    pending_cells: usize,
    due_holds: usize,
    due_reversals: usize,
    /// Scheduled reversals that only wait for the book's clock.
    waiting_reversals: usize,
    blocked_reversals: usize,
    derived: Vec<Check>,
    register_lag: Vec<RegisterLag>,
    open_drafts: usize,
    drafts_awaiting_promotion: usize,
    /// Restatement cases rehearsed and awaiting their approval.
    cases_awaiting_approval: usize,
    /// Bank statement lines across retained imports without an active confirmation.
    unmatched_bank_lines: usize,
    /// Entries in foreign money without their value in the book's currency.
    unvalued: fa_registers::UnvaluedForeignEntries,
    finding_runs: u32,
    /// Open findings across every recorded run, by severity name, most
    /// severe first; every severity is listed, zero included.
    open_findings: Vec<(&'static str, usize)>,
    steps: Vec<NextStep>,
    /// Length of the prefix whose registered route the caller holds.
    eligible: usize,
}

/// Severity names, most severe first (fa_lantern::Severity).
const SEVERITIES: [fa_lantern::Severity; 5] = [
    fa_lantern::Severity::Critical,
    fa_lantern::Severity::High,
    fa_lantern::Severity::Medium,
    fa_lantern::Severity::Low,
    fa_lantern::Severity::Info,
];

impl Survey {
    fn healthy(&self) -> bool {
        self.derived.iter().all(|c| c.status != Status::Fail)
    }
}

/// A step that only reads the book.
fn step(command: impl Into<String>, why: impl Into<String>) -> NextStep {
    NextStep {
        command: command.into(),
        why: why.into(),
        writes: false,
        draft: None,
    }
}

/// A step that writes the book (a setup, a resolution or a repair).
fn write_step(command: impl Into<String>, why: impl Into<String>) -> NextStep {
    NextStep {
        writes: true,
        ..step(command, why)
    }
}

/// The latest fiscal year whose ordinary periods are all closed while its
/// closing period has not been used.
fn year_to_close(periods: &[fa_journal::PeriodRow]) -> Option<i32> {
    let closed =
        |p: &fa_journal::PeriodRow| matches!(p.state, PeriodState::Closed | PeriodState::Locked);
    periods
        .iter()
        .filter(|p| p.kind == PeriodKind::Closing && p.state == PeriodState::Future)
        .map(|p| p.fiscal_year)
        .filter(|year| {
            let mut ordinary = periods
                .iter()
                .filter(|p| p.fiscal_year == *year && p.kind == PeriodKind::Normal)
                .peekable();
            ordinary.peek().is_some() && ordinary.all(closed)
        })
        .max()
}

/// Read the book once: periods, accounts, pending cells, derived-state
/// health, the daemon, and the next steps that state calls for.
fn survey(ctx: &mut Ctx<'_>, args: &Args) -> Result<Survey, Fail> {
    let bound = ctx.authority().is_some();
    let capability = ctx.capability(args, &["read"])?;
    let held = ctx.books.is_held();
    let (dir, _) = ctx.books.locate(args)?;
    let who = ctx.principal(args);
    let mut book = ctx.books.open_admitted(args, |book| {
        crate::cli::admit_whole_book_read(book, &capability, &[], "surveying the book")
    })?;
    let daemon = if held {
        "serving".to_string()
    } else {
        let holder = verbs::registry()
            .ok()
            .and_then(|reg| Lease::holder(&dir, &reg.daemon.lease));
        match holder {
            None => "absent".to_string(),
            Some(h) if h == own_note() => "absent".to_string(),
            Some(h) => format!("held: {h}"),
        }
    };
    let periods = book.periods(&capability)??;
    let mut by_state: Vec<(String, i128)> = Vec::new();
    for p in &periods {
        match by_state.iter_mut().find(|(n, _)| *n == p.state.name()) {
            Some((_, n)) => *n += 1,
            None => by_state.push((p.state.name().to_string(), 1)),
        }
    }
    let open: Vec<String> = periods
        .iter()
        .filter(|p| p.state == PeriodState::Open)
        .map(|p| p.code.clone())
        .collect();
    let accounts = book.accounts(&capability)??.len();
    let open_codes: Vec<&str> = open.iter().map(String::as_str).collect();
    let pending_cells: usize = book
        .fold_periods(&capability, &open_codes)??
        .iter()
        .map(|fold| fold.pending.len())
        .sum();
    // FA-CFG-02: a due-but-unswept hold is still pending; it is reported
    // as due until the sweep expires it.
    let due_holds = book.due_holds(&capability)??.len();
    // Scheduled work the journal does not hold yet (fa-r8zg.33). A reversal
    // that waits only for the book's clock is counted apart from one whose
    // period has not opened: nobody opens a period to release it.
    let scheduled = scheduled::automatic(&book, &capability)?;
    let reversals = |wanted: fn(&Scheduled) -> bool| {
        scheduled
            .iter()
            .filter(|item| item.kind == "reversal" && wanted(item))
            .count()
    };
    let due_reversals = reversals(|item| item.stage == Stage::Due);
    let waiting_reversals = reversals(Scheduled::waits_for_clock);
    let blocked_reversals = reversals(|item| item.stage == Stage::Blocked);
    let (derived, register_lag) = derived_state(&mut book, &capability);
    // Drafts: a draft never holds an intent the kernel refused, so an open
    // draft with planned intents is work awaiting promotion by an approver
    // who is not its owner (plan §15.2). No other approval is persisted
    // before its commit: a plan is portable bytes until it is committed.
    let drafts = book.drafts(&capability)??;
    let open_drafts: Vec<_> = drafts
        .iter()
        .filter(|d| d.state == fa_journal::DraftState::Open)
        .collect();
    let awaiting: Vec<_> = open_drafts
        .iter()
        .filter(|d| !d.intents.is_empty())
        .collect();
    // Restatement cases (plan §8.3): a rehearsed case waits for its
    // dual-control approval, the other journaled approval a book holds open.
    let cases = book.cases(&capability)??;
    let rehearsed: Vec<_> = cases
        .iter()
        .filter(|c| c.state == fa_journal::CaseState::Rehearsed)
        .collect();
    let (unmatched_bank_lines, first_unmatched_bank_import) =
        book.unmatched_bank_lines(&capability)??;
    // Said now, because otherwise the first report in the book's currency
    // says it at the month's end (fa-r8zg.32).
    let unvalued = book.unvalued_foreign_entries(&capability, None)??;
    // Findings: every recorded run, and each finding's current review
    // status at the head (Open until acknowledged or dismissed).
    let mut open_findings: Vec<(&'static str, usize)> =
        SEVERITIES.iter().map(|sev| (sev.name(), 0)).collect();
    let mut most_severe: Option<(usize, [u8; 32])> = None;
    let mut request = fa::findings::lookup::FindingRunPageRequest {
        limit: fa::findings::lookup::MAX_FINDING_RUN_PAGE,
        ..Default::default()
    };
    let finding_runs = loop {
        let page = book.finding_runs(who, &capability, &request)??;
        for run in &page.runs {
            let history =
                book.finding_run_review_history(who, &capability, &run.certificate_digest, None)??;
            for finding in &history.histories {
                if finding.status() != fa::findings::review::FindingReviewStatus::Open {
                    continue;
                }
                let severity = finding.finding.finding.severity;
                let rank = SEVERITIES
                    .iter()
                    .position(|sev| *sev == severity)
                    .ok_or_else(|| Fail::Internal("unregistered finding severity".into()))?;
                open_findings[rank].1 += 1;
                if most_severe.is_none_or(|(worst, _)| rank < worst) {
                    most_severe = Some((rank, run.certificate_digest));
                }
            }
        }
        match page.next_cursor {
            Some(cursor) => request.after = Some(cursor),
            None => break page.total_recorded_runs,
        }
    };

    let engagements = book.engagements(&capability)??;
    let active_audit_engagement = engagements.iter().find(|e| {
        e.state == fa_journal::EngagementState::Open
            && matches!(
                e.profile.kind,
                fa_journal::EngagementKind::Audit
                    | fa_journal::EngagementKind::Examination
                    | fa_journal::EngagementKind::Investigation
            )
    });

    // The next steps, from the state (the first is the most urgent).
    let mut steps = Vec::new();
    if accounts == 0 {
        steps.push(step(
            "fa chart templates --json",
            "the book has no accounts; inspect the embedded chart templates or install a chart with `fa chart import`",
        ));
    } else if periods.is_empty() {
        let initial_year = match &book.context().calendar.kind {
            fa_time::CalendarKind::Custom { years } => {
                years.first().map_or(2026, |y| y.fiscal_year)
            }
            _ => 2026,
        };
        steps.push(write_step(
            format!("fa period create --fiscal-year {initial_year} --json"),
            "entries post into periods; create the fiscal year's",
        ));
    } else if open.is_empty() {
        // An ordinary entry needs an ordinary period. The opening, adjustment
        // and closing periods of a year can stay Future for good, and they
        // are listed before the months of the next one.
        let next = periods
            .iter()
            .filter(|p| p.kind == PeriodKind::Normal && p.state == PeriodState::Future)
            .min_by_key(|p| p.start);
        if let Some(next) = next {
            steps.push(write_step(
                format!("fa period open {} --json", next.code),
                "no period is open, so nothing can post",
            ));
        } else {
            let next_year = periods
                .iter()
                .map(|p| p.fiscal_year)
                .max()
                .unwrap_or(2025)
                .saturating_add(1);
            steps.push(step(
                "fa period list --json",
                format!(
                    "no ordinary period is open or still to come; inspect the periods or create the next fiscal year with `fa period create --fiscal-year {next_year} --json`"
                ),
            ));
        }
        if let Some(year) = year_to_close(&periods) {
            steps.push(step(
                "fa robot-docs bookkeeping year --json",
                format!(
                    "every ordinary period of FY{year} is closed, and its closing period is not: this page closes a year"
                ),
            ));
        }
    }
    // Failures first, then warnings that name their remedy.
    for check in derived
        .iter()
        .filter(|c| c.status == Status::Fail)
        .chain(derived.iter().filter(|c| c.status == Status::Warn))
    {
        if let Some(command) = &check.command {
            let why = format!("{}: {}", check.name, check.detail);
            steps.push(if check.repairs {
                write_step(command.clone(), why)
            } else {
                step(command.clone(), why)
            });
        }
    }
    let to_sweep = due_holds + scheduled.iter().filter(|item| item.wants_sweep()).count();
    // A sweep cannot end a clock gap, so it is not offered over one.
    let clock_gap = book.clock_gap(&capability)??;
    let stopped = scheduled
        .iter()
        .filter(|item| item.wants_confirmation())
        .count();
    if let Some(gap) = clock_gap
        && to_sweep + stopped > 0
    {
        steps.push(write_step(
            format!("{} --json", scheduled::CONFIRM_CLOCK),
            format!(
                "the book's latest clock record says {}, {} days after its last confirmed one, so {} hold(s), scheduled reversal(s) or recurring entr(ies) stand still; if that time is right, a person confirms it and runs fa sweep now, otherwise correct this host's clock first",
                fa_time::UtcInstant::from_unix_ns(gap.latest.observed_utc_ns),
                gap.days(),
                to_sweep + stopped,
            ),
        ));
    } else if to_sweep > 0 {
        steps.push(write_step(
            "fa sweep now --json",
            format!(
                "{to_sweep} hold(s), scheduled reversal(s) or recurring entr(ies) wait for the book's clock or a sweep; this records the clock, then releases and posts what is due"
            ),
        ));
    }
    let blocked = scheduled
        .iter()
        .filter(|item| item.stage == Stage::Blocked)
        .count();
    if blocked > 0 {
        steps.push(step(
            "fa schedule list --json",
            format!("{blocked} scheduled reversal(s) or recurring entr(ies) are blocked; each names its reason and the command that resolves it"),
        ));
    }
    if let Some((first, class)) = unvalued.first {
        let way_out = match class {
            EntryClass::PENDING => {
                "This is the first, a hold: `fa resolve` voids it, and the hold is entered again with the rate of its day in the intent's \"fx\" block"
            }
            EntryClass::MIGRATION => {
                "This is the first, an imported entry: `fa replace` records it again on a day of an open month (of its own fiscal year if it has income or expense) with the rate of that day (`--effective`, and the intent's \"effective_date\" and \"fx\" block). Where no such month is open, and for an entry in a Closing period, the old books are imported again into a new book, with their rates"
            }
            _ => {
                "This is the first: `fa replace` records it again with the rate of its day in the intent's \"fx\" block. If its month is Locked, both halves take a day of a later open month (of the same fiscal year if it has income or expense) and its rate (`--effective`, and the intent's \"effective_date\")"
            }
        };
        let own = book
            .context()
            .units
            .get(book.base_unit())
            .map_or("its own currency", |unit| unit.code.as_str());
        steps.push(step(
            format!("fa entry show {:032x} --json", first.0),
            format!(
                "{} entr(ies) in foreign money carry no value in {own}, so no report in {own} can cover them. A year cannot close while one of them, other than a hold, stands on its income or expense accounts. {way_out}",
                unvalued.entries
            ),
        ));
    }
    if let Some((rank, certificate)) = most_severe {
        let open: usize = open_findings.iter().map(|(_, n)| n).sum();
        steps.push(step(
            format!(
                "fa finding list --certificate C:{} --json",
                crate::cli::hex(&certificate)
            ),
            format!(
                "{open} open finding(s) await review; this run holds a {} one (review each with `fa finding review` and `--action acknowledge|dismiss`)",
                open_findings[rank].0
            ),
        ));
    }
    if finding_runs == 0
        && let Some(eng) = active_audit_engagement
    {
        let kind = eng.profile.kind.name();
        let id = &eng.profile.engagement;
        steps.push(step(
            "fa jet --json",
            format!(
                "open {kind} engagement `{id}` has no recorded finding runs; run the journal-entry test battery"
            ),
        ));
        steps.push(step(
            "fa procedure list --json",
            format!(
                "open {kind} engagement `{id}` has no recorded finding runs; list the registered analytical procedures"
            ),
        ));
    }
    if let Some(draft) = awaiting.first() {
        steps.push(step(
            format!("fa draft show {} --json", draft.body.name),
            format!(
                "{} draft(s) hold planned intents awaiting promotion by an approver who is not the owner; `{}` holds {}",
                awaiting.len(),
                draft.body.name,
                draft.intents.len()
            ),
        ));
    }
    if let Some(case) = rehearsed.first() {
        steps.push(step(
            format!("fa case show {} --json", case.body.ordinal),
            format!(
                "{} restatement case(s) rehearsed and awaiting dual-control approval; `fa case approve {}` shows the manifest two Human approvers approve",
                rehearsed.len(),
                case.body.ordinal
            ),
        ));
    }
    if let Some(manifest_oid) = first_unmatched_bank_import {
        let manifest = crate::cli::hex(&manifest_oid.0);
        if bound && !capability.holds(fa_policy::Op::Privileged) {
            steps.push(step(
                format!("fa bank history --import {manifest} --json"),
                format!("{unmatched_bank_lines} bank statement line(s) lack active confirmation. Inspect match history. Replaying the full source needs privileged disclosure."),
            ));
        } else {
            let grant = if bound { "" } else { " --grant privileged" };
            steps.push(step(
                format!("fa bank match --import {manifest}{grant} --json"),
                format!("{unmatched_bank_lines} bank statement line(s) have no active confirmation; inspect proposals for manifest {manifest}"),
            ));
        }
    }
    if pending_cells > 0 {
        steps.push(NextStep {
            // Resolutions are batchable intents: an Agent plans them into a
            // draft instead.
            draft: Some((
                "resolve-holds",
                "fa draft plan resolve-holds --intent resolution.json --json",
            )),
            ..write_step(
                "fa resolve --intent resolution.json --json",
                format!(
                    "{pending_cells} register cell(s) carry reserved amounts: resolve the holds that are done"
                ),
            )
        });
    }
    if let Some(latest) = open.last() {
        steps.push(step(
            format!("fa tb --period {latest} --json"),
            "the trial balance of the latest open period",
        ));
    }
    // A date after the latest clock record may simply not have come, so this
    // never outranks work that can be done now.
    if blocked == 0
        && let Some(next) = scheduled
            .iter()
            .filter(|item| {
                item.waits_for_clock() && !item.wants_sweep() && !item.wants_confirmation()
            })
            .filter_map(|item| item.date)
            .min()
    {
        steps.push(step(
            "fa schedule list --json",
            format!("scheduled entries are dated after the book's latest clock record; run fa sweep now on or after {next}"),
        ));
    }
    let (steps, eligible) = rank_for(bound, &capability, steps);
    Ok(Survey {
        book_id: book.context().book_id.to_hex(),
        daemon,
        periods: periods.len(),
        by_state,
        open,
        accounts,
        pending_cells,
        due_holds,
        due_reversals,
        waiting_reversals,
        blocked_reversals,
        derived,
        register_lag,
        open_drafts: open_drafts.len(),
        drafts_awaiting_promotion: awaiting.len(),
        cases_awaiting_approval: rehearsed.len(),
        unmatched_bank_lines,
        unvalued,
        finding_runs,
        open_findings,
        steps,
        eligible,
    })
}

/// Rank the next steps for the caller (plan §15.3: `fa next` ranks actions
/// for the caller's capability). The embedded owner grants itself each
/// command's ops, so its order is the state's. A launch capability (token,
/// fad session, MCP) runs the steps whose registered bound-route ops it
/// holds first; the rest follow, naming the ops they need. An Agent profile
/// never writes the trunk (plan §14.2), so no step that writes the book is
/// suggested to it.
fn rank_for(
    bound: bool,
    capability: &fa_policy::Capability,
    steps: Vec<NextStep>,
) -> (Vec<NextStep>, usize) {
    if !bound {
        let count = steps.len();
        return (steps, count);
    }
    let agent = capability.profile() == fa_policy::Profile::Agent;
    // An Agent never writes the book: a write a draft can take becomes that
    // draft's opening, naming the plan to run into it and who promotes it;
    // any other write is not offered.
    let steps = steps.into_iter().filter_map(|st| match (agent && st.writes, st.draft) {
        (false, _) => Some(st),
        (true, Some((name, plan))) => Some(NextStep {
            command: format!("fa draft new {name} --json"),
            why: format!(
                "{}; this Agent capability never writes trunk: open the draft, plan each intent into it with `{plan}`, and a Human approver who is not you promotes it (plan §15.2)",
                st.why
            ),
            writes: true,
            draft: None,
        }),
        (true, None) => None,
    });
    let Ok(reg) = verbs::registry() else {
        return (steps.collect(), 0);
    };
    let mut runnable = Vec::new();
    let mut needing = Vec::new();
    for st in steps {
        let words: Vec<String> = st
            .command
            .split_whitespace()
            .skip(1)
            .map(str::to_string)
            .collect();
        let Ok(parsed) = crate::args::parse(&words, &reg.value_flags(), &reg.switches()) else {
            needing.push(st);
            continue;
        };
        let Some(verb) = parsed.positional.first() else {
            needing.push(st);
            continue;
        };
        let Some((ops, _)) = crate::cli::bound_command_rule(verb, &parsed) else {
            needing.push(NextStep {
                why: format!("{} (unavailable on the bound route)", st.why),
                ..st
            });
            continue;
        };
        let missing: Vec<&str> = ops
            .iter()
            .filter(|op| !capability.holds(**op))
            .map(|op| op.name())
            .collect();
        if missing.is_empty() {
            runnable.push(st);
        } else {
            needing.push(NextStep {
                why: format!(
                    "{} (needs {}, which this capability does not hold)",
                    st.why,
                    missing.join(", ")
                ),
                ..st
            });
        }
    }
    let count = runnable.len();
    runnable.extend(needing);
    (runnable, count)
}

fn no_arguments(args: &Args, example: &str) -> Result<(), Fail> {
    match args.positional.get(1) {
        Some(extra) => Err(crate::cli::usage(
            format!("unexpected argument `{extra}`"),
            example,
        )),
        None => Ok(()),
    }
}

/// `fa triage`: the book's state, and every next step in `next_actions`.
pub(crate) fn triage_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    no_arguments(args, "fa triage --book <dir> --json")?;
    let sv = survey(ctx, args)?;
    let actions: Vec<(String, String)> = sv
        .steps
        .iter()
        .map(|st| (st.command.clone(), st.why.clone()))
        .collect();
    let health = if sv.healthy() { "ok" } else { "failing" };
    let mut text = format!(
        "book {} · {} periods ({}) · open: {} · {} accounts · {} pending cell(s) · due: {} hold(s), {} reversal(s) ({} waiting for the clock, {} blocked) · derived state {} · daemon {}",
        sv.book_id,
        sv.periods,
        sv.by_state
            .iter()
            .map(|(k, v)| format!("{k} {v}"))
            .collect::<Vec<_>>()
            .join(", "),
        if sv.open.is_empty() {
            "none".to_string()
        } else {
            sv.open.join(" ")
        },
        sv.accounts,
        sv.pending_cells,
        sv.due_holds,
        sv.due_reversals,
        sv.waiting_reversals,
        sv.blocked_reversals,
        health,
        sv.daemon
    );
    let open_findings: usize = sv.open_findings.iter().map(|(_, n)| n).sum();
    text.push_str(&format!(
        "\ndrafts: {} open, {} awaiting promotion · cases awaiting approval: {} · unmatched bank lines: {} · foreign entries without a value: {} · findings: {} open across {} run(s) ({}) · register lag: {}",
        sv.open_drafts,
        sv.drafts_awaiting_promotion,
        sv.cases_awaiting_approval,
        sv.unmatched_bank_lines,
        sv.unvalued.entries,
        open_findings,
        sv.finding_runs,
        sv.open_findings
            .iter()
            .map(|(name, n)| format!("{name} {n}"))
            .collect::<Vec<_>>()
            .join(", "),
        if sv.register_lag.is_empty() {
            "no materialized period".to_string()
        } else {
            sv.register_lag
                .iter()
                .map(|lag| format!("{} {} entr(ies)", lag.period, lag.lag_entries))
                .collect::<Vec<_>>()
                .join(", ")
        }
    ));
    for st in &sv.steps {
        text.push_str(&format!("\nnext: {}   ({})", st.command, st.why));
    }
    ctx.out.event_with_actions(
        "book_triage",
        vec![
            ("health", s(health)),
            ("eligible_actions", Json::Int(sv.eligible as i128)),
            ("daemon", s(&sv.daemon)),
            ("periods", Json::Int(sv.periods as i128)),
            (
                "periods_by_state",
                Json::Obj(
                    sv.by_state
                        .iter()
                        .map(|(k, v)| (k.clone(), Json::Int(*v)))
                        .collect(),
                ),
            ),
            ("open_periods", Json::Arr(sv.open.iter().map(s).collect())),
            ("accounts", Json::Int(sv.accounts as i128)),
            ("pending_cells", Json::Int(sv.pending_cells as i128)),
            ("due_holds", Json::Int(sv.due_holds as i128)),
            ("due_reversals", Json::Int(sv.due_reversals as i128)),
            ("waiting_reversals", Json::Int(sv.waiting_reversals as i128)),
            ("blocked_reversals", Json::Int(sv.blocked_reversals as i128)),
            (
                "derived",
                Json::Arr(sv.derived.iter().map(Check::json).collect()),
            ),
            (
                "register_watermark_lag",
                Json::Arr(sv.register_lag.iter().map(RegisterLag::json).collect()),
            ),
            ("open_drafts", Json::Int(sv.open_drafts as i128)),
            (
                "drafts_awaiting_promotion",
                Json::Int(sv.drafts_awaiting_promotion as i128),
            ),
            (
                "cases_awaiting_approval",
                Json::Int(sv.cases_awaiting_approval as i128),
            ),
            (
                "pending_approvals",
                Json::Int((sv.drafts_awaiting_promotion + sv.cases_awaiting_approval) as i128),
            ),
            (
                "unmatched_bank_lines",
                Json::Int(sv.unmatched_bank_lines as i128),
            ),
            (
                "unvalued_foreign_entries",
                Json::Int(i128::from(sv.unvalued.entries)),
            ),
            (
                "first_unvalued_entry",
                sv.unvalued
                    .first
                    .map_or(Json::Null, |(vid, _)| s(format!("{:032x}", vid.0))),
            ),
            ("finding_runs", Json::Int(i128::from(sv.finding_runs))),
            (
                "open_findings_by_severity",
                Json::Obj(
                    sv.open_findings
                        .iter()
                        .map(|(name, n)| ((*name).to_string(), Json::Int(*n as i128)))
                        .collect(),
                ),
            ),
        ],
        &text,
        &actions,
    );
    Ok(())
}

/// `fa next`: the single most urgent next step as data (the rest follow in
/// `next_actions`). A step that needs authority this build does not
/// self-issue names it in its command (`--grant approve`, `--grant witness`).
pub(crate) fn next_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    no_arguments(args, "fa next --book <dir> --json")?;
    let sv = survey(ctx, args)?;
    let mut steps = sv.steps.into_iter();
    let first = if sv.eligible > 0 { steps.next() } else { None };
    let actions: Vec<(String, String)> = steps.map(|st| (st.command, st.why)).collect();
    let text = first.as_ref().map_or_else(
        || if actions.is_empty() {
            "nothing to do".to_string()
        } else {
            "no step is available under this authority; review the outstanding actions in fa triage --json".into()
        },
        |st| format!("{}   ({})", st.command, st.why),
    );
    ctx.out.event_with_actions(
        "next_step",
        vec![
            (
                "eligible_actions",
                Json::Int(sv.eligible.saturating_sub(1) as i128),
            ),
            (
                "command",
                first.as_ref().map_or(Json::Null, |st| s(&st.command)),
            ),
            ("why", first.as_ref().map_or(Json::Null, |st| s(&st.why))),
        ],
        &text,
        &actions,
    );
    Ok(())
}
