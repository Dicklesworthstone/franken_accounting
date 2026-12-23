//! A registered signing key for each principal a CLI test approves as
//! (fa-z46b): an approval needs `--sign-key`, so a test cites
//! `"--sign-key", &signing_key(&book, "controller")` beside `"--as"`.
//!
//! The key is made and registered with the real commands. Include it by
//! `#[path]` in a target that does not use `cli_support`.

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::process::Command;

/// `fa <args>`, which must succeed.
fn succeed(args: &[&str]) {
    let output = Command::new(env!("CARGO_BIN_EXE_fa"))
        .args(args)
        .env_remove("FA_BOOK")
        .env_remove("FA_TOKEN")
        .output()
        .expect("run fa");
    assert!(
        output.status.success(),
        "args={args:?}\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Where `principal`'s key for `book` is kept: beside the book.
fn key_file(book: &Path, principal: &str) -> PathBuf {
    let name = book
        .file_name()
        .expect("a book path names a directory")
        .to_string_lossy();
    book.with_file_name(format!("{name}-{principal}.signing-key"))
}

/// The key file `principal` approves with in `book`. The first call for a
/// pair makes the key and registers it, which publishes one control entry;
/// later calls only name the file.
pub fn signing_key(book: &Path, principal: &str) -> String {
    let path = key_file(book, principal);
    let key = path.display().to_string();
    if !path.exists() {
        let book = book.display().to_string();
        succeed(&["principal", "key", "new", "--out", &key]);
        succeed(&[
            "--book",
            &book,
            "principal",
            "key",
            "add",
            "--sign-key",
            &key,
            "--as",
            principal,
        ]);
    }
    key
}

/// `--sign-key <file>` once [`signing_key`] has registered `principal`'s
/// key in `book`, else nothing: a principal with a key must sign its
/// attestations as well (FA-REF-206).
pub fn attesting_key(book: &Path, principal: &str) -> Vec<String> {
    let path = key_file(book, principal);
    if path.exists() {
        vec!["--sign-key".into(), path.display().to_string()]
    } else {
        Vec::new()
    }
}
