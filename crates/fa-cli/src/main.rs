//! `fa` — the FrankenAccounting command line (plan §15.3, Appendix D). The
//! commands live in the `fa_cli` library, shared with the `fad` daemon; this
//! binary is the front door ([`fa_cli::entry::fa`]): it runs a command
//! directly under the book's writer lease, or through the `fad` that holds it.
//! A panic is reported as one error event with exit 5 ([`fa_cli::panic`]).

#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    fa_cli::panic::install("fa");
    // Detect the requested output mode even after a non-UTF-8 argument.
    // Never dispatch lossy text or echo a caller's argument bytes.
    let mut invalid = None;
    let argv: Vec<String> = std::env::args_os()
        .skip(1)
        .enumerate()
        .map(|(index, arg)| {
            arg.into_string().unwrap_or_else(|_| {
                invalid.get_or_insert(index + 1);
                String::new()
            })
        })
        .collect();
    let code = fa_cli::panic::run_reporting(&argv, || {
        if let Some(position) = invalid {
            return fa_cli::cli::usage_error(
                &argv,
                format!("argument {position} is not valid UTF-8"),
                "Use UTF-8 for that argument or supply a UTF-8 path to the original bytes.",
                false,
            )
            .0;
        }
        // Debug builds only: the never-silent-fail test's deliberate panic.
        #[cfg(debug_assertions)]
        if std::env::var_os("FA_TEST_PANIC").is_some() {
            std::panic::panic_any(
                "FA_TEST_PANIC: a deliberate panic for the never-silent-fail test",
            );
        }
        fa_cli::entry::fa(&argv, false).0
    });
    ExitCode::from(code)
}
