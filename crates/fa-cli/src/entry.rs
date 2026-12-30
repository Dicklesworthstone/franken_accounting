//! The `fa` front door: run a command directly under the book's writer
//! lease, or through the `fad` daemon that holds it (plan §5.10, §15.3).
//!
//! - `fa book create` validates every argument before anything is written;
//!   only then does its handler create the directory and take the writer
//!   lease, and key creation and genesis run under that same lease. A refused
//!   create leaves no directory, lease note or key.
//! - Lease I/O failures refuse execution; they never authorize an unlocked
//!   book open. Only book-independent discovery may run without a lease.
//! - The lease is free: take it, run directly, release it. Every direct
//!   command is the book's one writer for its duration.
//! - Another command holds the lease: wait for its end, then take the lease
//!   ([`Lease::acquire_in_turn`]). Commands started at the same moment run one
//!   after another.
//! - The lease is held by anybody else: send the command line to the book's
//!   daemon and replay its stdout, stderr and exit code verbatim. If nothing
//!   answers on the socket, or a command before this one takes too long,
//!   refuse FA-REF-018, exit 6.
//!
//! `--via fad` insists on the daemon (exit 4 when none serves the book);
//! `--via direct` refuses (FA-REF-018) instead of routing when a fad holds the
//! lease. These are the embedded-owner entry points. An MCP host must use
//! [`fa_with_authority`], which keeps its launch capability and never routes
//! through the unauthenticated daemon protocol.

use std::io::Write;

use crate::args;
use crate::authority::{CapabilityToken, LaunchAuthority};
use crate::cli::{self, Books, Captured, Files};
use crate::client::{self, Asked, ClientError};
use crate::lease::{Lease, LeaseError};
use crate::verbs;

mod routing;
mod signing;

/// Run one `fa` command line. With `capture`, the output is returned instead
/// of written to stdio.
pub fn fa(argv: &[String], capture: bool) -> (u8, Captured) {
    fa_with(argv, Files::default(), capture)
}

/// [`fa`] with the files and stdin the command's arguments resolve against
/// (`fa_cli::cli::Files`): a trusted embedded-owner host hands a forwarded
/// stdin here instead of the process's own. Through a daemon, the forwarded
/// bytes travel in the request. MCP hosts use [`fa_with_authority`] instead.
pub fn fa_with(argv: &[String], files: Files, capture: bool) -> (u8, Captured) {
    let env_token = std::env::var("FA_TOKEN").ok().filter(|s| !s.is_empty());
    fa_with_env_token(argv, env_token.as_deref(), files, capture)
}

/// [`fa_with`] with an explicit `FA_TOKEN` fallback path (or `None` when unset).
pub fn fa_with_env_token(
    argv: &[String],
    env_token: Option<&str>,
    files: Files,
    capture: bool,
) -> (u8, Captured) {
    let Ok(reg) = verbs::registry() else {
        // `cli::run` reports the unreadable registry itself.
        return cli::run(argv, Books::Dir, files, capture);
    };
    // Route exactly what dispatch would execute. In particular, a registered
    // alias or corrected read must still honor FA_TOKEN, --token and --via.
    let (routed, corrections) = cli::correct_read_flags(argv, reg);
    let parsed = match args::parse(&routed, &reg.value_flags(), &reg.switches()) {
        Ok(parsed) => parsed,
        Err(e) => return cli::usage_error(&routed, e.message, e.fix, capture),
    };
    let via = parsed.flag("--via");
    if let Some(other) = via.filter(|v| *v != "fad" && *v != "direct") {
        return cli::usage_error(
            &routed,
            format!("--via `{other}` is not a transport"),
            "--via fad (through the book's daemon) or --via direct (open the book here)",
            capture,
        );
    }
    let env_token = env_token.filter(|s| !s.is_empty());
    if parsed.flag("--token").is_some() || env_token.is_some() {
        // Re-encoding parsed tokens discards their original spelling. Avoid
        // silently executing a guess when the correction cannot travel.
        if let Some((flag, fix)) = corrections.first() {
            return cli::usage_error(
                &routed,
                format!("unknown flag {flag} on a --token or FA_TOKEN request"),
                format!("replace {flag} with {fix} and retry with the same token"),
                capture,
            );
        }
        return fa_with_token(&routed, &parsed, env_token, files, capture);
    }
    if discovery(&parsed, reg) {
        return cli::run(argv, Books::Dir, files, capture);
    }
    // The lease, the socket and the forwarded command all name the book the
    // command will open: its path in the caller's working directory.
    let Some(dir) = cli::named_book(&parsed, files.cwd.as_deref()) else {
        return cli::run(argv, Books::Dir, files, capture);
    };
    if via == Some("fad") {
        return through_daemon(argv, &parsed, &dir, None, None, &files, capture);
    }
    let words = command_words(&parsed, reg);
    let note = format!("fa pid={}", std::process::id());
    if words == ["book", "create"] || words == ["demo", "init"] {
        if !dir.exists() {
            let books = Books::LeasedOnOpen {
                lease: reg.daemon.lease.clone(),
                note,
                held: None,
            };
            return cli::run(argv, books, files, capture);
        }
        if !Lease::is_book_dir(&dir) && !Lease::is_empty_or_lease_only(&dir, &reg.daemon.lease) {
            return cli::environment_error(
                argv,
                format!(
                    "cannot prepare book directory {} for its writer lease: directory is not a book and is not empty",
                    dir.display()
                ),
                capture,
            );
        }
        if !Lease::is_book_dir(&dir) {
            // Genesis: the handler validates every argument, then prepares
            // the directory and takes this same writer lease before any key
            // or store byte (`Books::lease_for_genesis`).
            let books = Books::LeasedOnOpen {
                lease: reg.daemon.lease.clone(),
                note,
                held: None,
            };
            return cli::run(argv, books, files, capture);
        }
    } else if !Lease::is_book_dir(&dir) {
        let books = Books::LeasedOnOpen {
            lease: reg.daemon.lease.clone(),
            note,
            held: None,
        };
        return cli::run(argv, books, files, capture);
    } else if Lease::holder_in_turn(&dir, &reg.daemon.lease).is_none()
        && let Err(error @ fa::book::BookError::KeyFilePermissions { .. }) =
            fa::book::BookKeys::check_permissions(&cli::keys_path(
                &parsed,
                &dir,
                files.cwd.as_deref(),
            ))
    {
        if words == ["doctor"] {
            let books = Books::LeasedOnOpen {
                lease: reg.daemon.lease.clone(),
                note,
                held: None,
            };
            return cli::run(argv, books, files, capture);
        }
        return cli::book_error(argv, error, capture);
    }
    match Lease::acquire_in_turn(&dir, &reg.daemon.lease, &note) {
        Ok(lease) => {
            let result = cli::run(argv, Books::Dir, files, capture);
            drop(lease);
            result
        }
        Err(LeaseError::Io { ref error, .. })
            if error.kind() == std::io::ErrorKind::NotFound && !dir.exists() =>
        {
            let books = Books::LeasedOnOpen {
                lease: reg.daemon.lease.clone(),
                note,
                held: None,
            };
            cli::run(argv, books, files, capture)
        }
        Err(error @ LeaseError::Io { .. }) => cli::environment_error(
            argv,
            format!("cannot acquire the book's writer lease: {error}"),
            capture,
        ),
        Err(held @ LeaseError::Held { .. }) => {
            if via == Some("direct") {
                cli::refuse(argv, held.refusal(&dir), capture)
            } else {
                through_daemon(argv, &parsed, &dir, Some(held), None, &files, capture)
            }
        }
    }
}

/// `fa --token <file>` (plan §14.2, bead fa-r3q): act as the holder of an
/// issued capability token instead of the embedded owner. The token fixes
/// the principal and its journaled capability, so `--as` and `--grant` are
/// refused beside it. An explicit Human operator token may confirm commands;
/// tokens admitted by MCP keep its restricted posture on both the direct and
/// daemon routes.
fn fa_with_token(
    argv: &[String],
    parsed: &args::Args,
    env_token: Option<&str>,
    files: Files,
    capture: bool,
) -> (u8, Captured) {
    const FIX: &str = "fa --token <file> --book <dir> <command>   (the token names the principal; drop --as and --grant)";
    for flag in ["--as", "--grant"] {
        if parsed.flag(flag).is_some() {
            return cli::usage_error(
                argv,
                format!(
                    "{flag} cannot be combined with --token: the token fixes the principal and its operations"
                ),
                FIX,
                capture,
            );
        }
    }
    let path = parsed.flag("--token").or(env_token).unwrap_or_default();
    if path.is_empty() || path == "-" || parsed.flag_all("--token").len() > 1 {
        return cli::usage_error(argv, "--token names one holder's token file", FIX, capture);
    }
    let bytes = match std::fs::read(files.resolve(path)) {
        Ok(bytes) => bytes,
        Err(e) => {
            return cli::usage_error(
                argv,
                format!("--token {path}: cannot read the token file: {e}"),
                FIX,
                capture,
            );
        }
    };
    let token = match CapabilityToken::decode(&bytes) {
        Ok(token) => token,
        Err(e) => return cli::usage_error(argv, format!("--token {path}: {e}"), FIX, capture),
    };
    let Some(dir) = cli::named_book(parsed, files.cwd.as_deref()) else {
        return cli::usage_error(
            argv,
            "--token needs --book <dir> (or FA_BOOK)",
            FIX,
            capture,
        );
    };
    let keys = parsed
        .flag("--keys")
        .map(|_| cli::keys_path(parsed, &dir, files.cwd.as_deref()));
    // `fa doctor` looks beside the token file for keys an agent should not
    // hold (fa-unfy).
    let token_file = files.resolve(path);
    let token_file = std::fs::canonicalize(&token_file).unwrap_or(token_file);
    // Host paths are confined to the working directory the holder runs
    // `fa` in (relative paths only, fa-yha's containment rule): the session
    // reads and writes no file the same OS user could not already reach.
    let authority = match LaunchAuthority::from_operator_token(dir.clone(), keys, &token)
        .map(|authority| authority.with_working_directory(std::env::current_dir().ok()))
        .map(|authority| authority.with_token_file(token_file))
    {
        Ok(authority) => authority,
        Err(message) => {
            return cli::refuse(
                argv,
                fa_journal::Refusal::new(
                    fa_journal::refusal::code::CAPABILITY,
                    fa_journal::exit::SAFETY,
                    message,
                    "plan §14.2–§14.4 (exact issued authority and operator kind)",
                    "use an agent/preparer token, or a Human-operator token whose explicit operations exceed both MCP launch ceilings; the issuer must authorize the requested operations",
                ),
                capture,
            );
        }
    };
    let bound_argv = routing::bound_args(parsed);
    if let Ok(reg) = verbs::registry()
        && !discovery(parsed, reg)
        && let Ok(bound_parsed) = args::parse(&bound_argv, &reg.value_flags(), &reg.switches())
    {
        if parsed.flag("--via") == Some("fad") {
            // Preserve the caller's book spelling for the socket operation.
            // The launch authority still stores the absolute book path. A
            // relative address may fit sockaddr_un where that path does not.
            return through_daemon(
                &bound_argv,
                &bound_parsed,
                &dir,
                None,
                Some(&authority),
                &files,
                capture,
            );
        }
        if parsed.flag("--via") == Some("direct")
            && let Some(holder) = Lease::holder_in_turn(authority.book(), &reg.daemon.lease)
        {
            let held = LeaseError::Held {
                path: authority.book().join(&reg.daemon.lease),
                holder,
            };
            return cli::refuse_with_authority(
                &bound_argv,
                held.refusal(authority.book()),
                &authority,
                capture,
            );
        }
    }
    fa_with_authority(&bound_argv, files, &authority, capture)
}

/// Run a request under the authority fixed when an MCP server starts, or by
/// `fa --token`.
///
/// The capability is an in-process value, never a command-line argument or
/// an unauthenticated daemon frame. Discovery needs no book; every command
/// that may observe the book must take its configured writer lease. When
/// the book's fad holds the lease, a token-bound session presents its token
/// to the daemon, which binds the request to it (fa-r3q); a launch-config
/// session, which has no token to present, is refused.
pub fn fa_with_authority(
    argv: &[String],
    files: Files,
    authority: &LaunchAuthority,
    capture: bool,
) -> (u8, Captured) {
    let Ok(reg) = verbs::registry() else {
        return cli::run_with_authority(argv, Books::Dir, files, authority, capture);
    };
    let (routed, _) = cli::correct_read_flags(argv, reg);
    let parsed = match args::parse(&routed, &reg.value_flags(), &reg.switches()) {
        Ok(parsed) => parsed,
        Err(e) => {
            return cli::usage_error_with_authority(&routed, e.message, e.fix, authority, capture);
        }
    };
    // Judge parsed arguments, not strings inside an ordinary value or after
    // `--`. The bound dispatcher repeats this check and binds book/keys in
    // Args itself, so no appended argv can turn a positional value into an
    // authority override.
    for flag in [
        "--as",
        "--grant",
        "--yes",
        "--book",
        "--keys",
        "--via",
        "--principal",
        "--profile",
        "--token",
    ] {
        if flag == "--yes" && authority.can_confirm() {
            continue;
        }
        if parsed.flag(flag).is_some() || parsed.switch(flag) {
            return cli::usage_error_with_authority(
                argv,
                format!("{flag} cannot be supplied by a launch-bound request"),
                "identity, permissions, book and keys are fixed by this session's token or server; ask the operator for one with the required authority",
                authority,
                capture,
            );
        }
    }
    if discovery(&parsed, reg) {
        return cli::run_with_authority(argv, Books::Dir, files, authority, capture);
    }
    if authority.token().is_some()
        && let Some(holder) = Lease::holder_in_turn(authority.book(), &reg.daemon.lease)
    {
        // fad resolves this session's paths in the --files root it was
        // launched with, which must lie inside fad's own --files-root
        // (fa-smz9); one launched without --files names no host file there.
        if let Some(refused) =
            cli::refuse_unrooted_host_paths(argv, &parsed, reg, authority, capture)
        {
            return refused;
        }
        let held = LeaseError::Held {
            path: authority.book().join(&reg.daemon.lease),
            holder,
        };
        let mut daemon_files = files;
        if daemon_files.cwd.is_none() {
            daemon_files.cwd = authority.files().map(std::path::Path::to_path_buf);
        }
        return through_daemon(
            argv,
            &parsed,
            authority.book(),
            Some(held),
            Some(authority),
            &daemon_files,
            capture,
        );
    }
    // A valid principal can occupy 256 bytes by itself. Keep identity in
    // the access event, outside the bounded, single-line lease note.
    let note = format!("fa-mcp pid={}", std::process::id());
    // The writer lease is taken when the handler opens the book, after the
    // command's authority admission: a refused call never touches the book.
    let books = Books::LeasedOnOpen {
        lease: reg.daemon.lease.clone(),
        note,
        held: None,
    };
    cli::run_with_authority(argv, books, files, authority, capture)
}

/// Interpret registered aliases as the dispatcher does. Flag-looking values
/// and words after `--` remain data; never infer discovery from raw argv.
fn command_words(parsed: &args::Args, reg: &verbs::Registry) -> Vec<String> {
    reg.expand_alias(&parsed.positional)
}

/// What a command asks of the daemon, as far as a missing answer to it is
/// concerned.
fn asked(parsed: &args::Args, reg: &verbs::Registry) -> Asked {
    if !cli::only_reads(parsed, reg) {
        return Asked::Write;
    }
    match command_words(parsed, reg).as_slice() {
        [verb, target, ..] if verb == "verify" && target == "book" => Asked::WholeBook,
        _ => Asked::Read,
    }
}

fn discovery(parsed: &args::Args, reg: &verbs::Registry) -> bool {
    let words = command_words(parsed, reg);
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    parsed.switch("--help")
        || parsed.asks_version()
        || matches!(
            words.as_slice(),
            [] | ["help" | "capabilities" | "robot-docs", ..] | ["chart", "templates", ..]
        )
}

/// Forward a request to the book's fad. `session` is a token-bound session's
/// authority: the daemon binds the request to its token, and resolves its
/// paths in the `--files` root it was launched with, if it names one
/// (fa-smz9).
fn through_daemon(
    argv: &[String],
    parsed: &args::Args,
    dir: &std::path::Path,
    held: Option<LeaseError>,
    session: Option<&LaunchAuthority>,
    files: &Files,
    capture: bool,
) -> (u8, Captured) {
    let token = session.and_then(LaunchAuthority::token);
    let launch_files = session.and_then(LaunchAuthority::named_files);
    let Ok(reg) = verbs::registry() else {
        return cli::run(argv, Books::Dir, files.clone(), capture);
    };
    let (routed, corrections) = cli::correct_read_flags(argv, reg);
    if let Some((flag, fix)) = corrections.first() {
        return cli::usage_error(
            &routed,
            format!("unknown flag {flag} on a forwarded request"),
            format!("replace {flag} with {fix} and retry on the same daemon route"),
            capture,
        );
    }
    let encoded_token = match token.map(CapabilityToken::canonical_bytes).transpose() {
        Ok(token) => token,
        Err(e) => return cli::foundation_error(argv, format!("capability token: {e}"), capture),
    };
    let socket = dir.join(&reg.daemon.socket);
    let send = |parsed: &args::Args| -> Result<crate::wire::Response, cli::Fail> {
        let routed = match &encoded_token {
            None => routing::request(parsed, dir, files, &reg.daemon),
            Some(token) => routing::request_as(
                parsed,
                dir,
                files,
                &reg.daemon,
                Some(token.clone()),
                launch_files,
            ),
        };
        let request = routed.map_err(|error| match error {
            routing::Error::Usage(message) => cli::usage(
                message,
                "pass the unchanged plan or intent through a readable input file, or reduce the complete request size",
            ),
            routing::Error::Environment(message) => cli::Fail::Environment(message),
        })?;
        client::call(&socket, &request, &reg.daemon).map_err(|error| match error {
            ClientError::Connect(error) => match &held {
                Some(held) => cli::Fail::Refusal(held.refusal(dir)),
                None => cli::Fail::Environment(format!(
                    "no fad serves {} ({}: {error})",
                    dir.display(),
                    socket.display(),
                )),
            },
            error => {
                let (message, fix) = error.explained(asked(parsed, reg), dir);
                cli::Fail::Unanswered { message, fix }
            }
        })
    };
    let sign_on_client = parsed.flag("--sign-key").is_some();
    let response = if sign_on_client
        && parsed
            .positional
            .iter()
            .map(String::as_str)
            .take(3)
            .eq(["principal", "key", "retire"])
    {
        signing::retire(parsed, token, files, send)
    } else if parsed
        .positional
        .first()
        .is_some_and(|word| word == "approve")
        && sign_on_client
    {
        signing::approve(parsed, token, files, send)
    } else {
        send(parsed)
    };
    match response {
        Ok(response) => {
            if capture {
                (
                    response.exit,
                    Captured {
                        stdout: response.stdout,
                        stderr: response.stderr,
                    },
                )
            } else {
                let mut stdout = std::io::stdout().lock();
                let failure = stdout
                    .write_all(response.stdout.as_bytes())
                    .and_then(|()| stdout.flush())
                    .err()
                    .map(|error| error.kind());
                drop(stdout);
                let _ = std::io::stderr().write_all(response.stderr.as_bytes());
                (
                    cli::delivery_exit(response.exit, failure),
                    Captured::default(),
                )
            }
        }
        Err(error) => cli::host_failure(argv, error, capture),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A command counts as a write unless its route needs nothing but read or
    /// verify; what a missing answer says depends on it.
    #[test]
    fn a_missing_answer_is_read_by_what_the_command_asked_for() {
        let reg = verbs::registry().unwrap();
        for (words, expected) in [
            (&["verify", "book", "--json"][..], Asked::WholeBook),
            (
                &["verify", "registers", "--fiscal-year", "2026"],
                Asked::Read,
            ),
            (&["tb", "--period", "FY2026-P03"], Asked::Read),
            (
                &["tb", "--period", "FY2026-P03", "--certificate-out", "c"],
                Asked::Write,
            ),
            (&["gl", "--account", "1000"], Asked::Read),
            (&["post", "--intent", "e.json"], Asked::Write),
            (&["commit", "--plan", "p"], Asked::Write),
            (&["period", "close", "FY2026-P03"], Asked::Write),
            (&["no-such-command"], Asked::Write),
        ] {
            let argv: Vec<String> = words.iter().map(|word| (*word).to_string()).collect();
            let parsed = args::parse(&argv, &reg.value_flags(), &reg.switches()).unwrap();
            assert_eq!(asked(&parsed, reg), expected, "{words:?}");
        }
    }

    /// The robot line and the text on stderr both carry the next step.
    #[test]
    fn a_missing_answer_ends_in_an_error_with_a_next_step() {
        let error = ClientError::Timeout {
            timeout_ms: 300_000,
            phase: client::Phase::ReceivingResponse,
        };
        let argv = ["verify", "book", "--json"].map(String::from);
        let book = std::path::Path::new("/books/co");
        let (exit, out) = cli::unanswered(&argv, &error, Asked::WholeBook, book, true);
        assert_eq!(exit, 5, "{out:?}");
        let reg = verbs::registry().unwrap();
        assert_eq!(reg.check_line(out.stdout.trim()), Ok("error"));
        let line = crate::json::parse(out.stdout.trim()).unwrap();
        let data = line.get("data").unwrap();
        let fix = data.get("fix").and_then(crate::json::Json::as_str).unwrap();
        assert!(fix.contains("fa verify projections --book /books/co"));
        assert!(out.stderr.contains(&format!("\n  fix: {fix}")), "{out:?}");
    }

    #[test]
    fn robot_spelling_preserves_token_and_transport_selection() {
        for (words, env_token, clue) in [
            (
                &["capabilities", "--robot", "--token", "-"][..],
                None,
                "--token",
            ),
            (&["capabilities", "--robot"], Some("-"), "--token"),
            (&["capabilities", "--jsno"], Some("-"), "--token"),
            (
                &["tb", "--for-period=P", "--robot", "--via=unknown"],
                None,
                "--via",
            ),
        ] {
            let argv: Vec<String> = words.iter().map(|v| v.to_string()).collect();
            let (exit, out) = fa_with_env_token(&argv, env_token, Files::default(), true);
            assert_eq!(exit, 2, "{words:?}");
            assert_eq!(out.stdout.lines().count(), 1);
            let reg = verbs::registry().unwrap();
            assert_eq!(reg.check_line(out.stdout.trim()), Ok("error"));
            assert!(out.stdout.contains(clue), "{words:?} {out:?}");
        }
    }

    #[test]
    fn routed_guesses_never_silently_lose_the_correction() {
        for (words, token, expected) in [
            (
                &["capabilities", "--summray", "--json"][..],
                Some("-"),
                "--summary",
            ),
            (
                &[
                    "tb", "--period", "P", "--jsno", "--via", "fad", "--book", "missing",
                ],
                None,
                "--json",
            ),
            (&["tb", "--via=invalid", "--jsno"], None, "--via"),
        ] {
            let argv: Vec<String> = words.iter().map(|s| s.to_string()).collect();
            let (exit, out) = fa_with_env_token(&argv, token, Files::default(), true);
            assert_eq!(exit, 2, "{words:?} {out:?}");
            let line = crate::json::parse(&out.stdout).unwrap();
            let fix = line
                .get("data")
                .unwrap()
                .get("fix")
                .unwrap()
                .as_str()
                .unwrap();
            assert!(fix.contains(expected), "{words:?} {fix}");
        }
    }

    #[test]
    fn correcting_flags_preserves_literal_values_and_the_terminator() {
        let words = ["--description", "--robot", "tb", "--jsno", "--", "--robot"];
        let argv: Vec<String> = words.iter().map(|v| v.to_string()).collect();
        let (normalized, warnings) = cli::correct_read_flags(&argv, verbs::registry().unwrap());
        assert_eq!(
            normalized,
            ["--description", "--robot", "tb", "--json", "--", "--robot"]
        );
        assert_eq!(warnings.len(), 1);
    }

    #[test]
    fn the_forwarded_command_line_drops_via_and_names_the_book_absolutely() {
        let reg = verbs::registry().unwrap();
        let argv: Vec<String> = [
            "tb",
            "--via",
            "fad",
            "--book",
            "rel",
            "--period",
            "P",
            "--via=fad",
            "--json",
        ]
        .iter()
        .map(|s| (*s).to_string())
        .collect();
        let parsed = args::parse(&argv, &reg.value_flags(), &reg.switches()).unwrap();
        let request = routing::request(
            &parsed,
            std::path::Path::new("/abs/book"),
            &Files {
                cwd: Some("/client".into()),
                stdin: crate::cli::Stdin::Missing,
            },
            &reg.daemon,
        )
        .unwrap();
        let out = args::parse(&request.argv, &reg.value_flags(), &reg.switches()).unwrap();
        assert_eq!(out.positional, vec!["tb"]);
        assert_eq!(out.flag_all("--via"), Vec::<&str>::new());
        assert_eq!(out.flag_all("--book"), vec!["/abs/book"]);
        assert_eq!(out.flag_all("--period"), vec!["P"]);
        assert_eq!(out.switches, vec!["--json"]);
        assert_eq!(out.flags.len(), 2);
        assert_eq!(request.cwd.as_deref(), Some("/client"));
    }
}
