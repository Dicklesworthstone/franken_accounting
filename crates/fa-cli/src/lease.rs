//! The book's writer lease (plan §5.10; Appendix D, FA-REF-018).
//!
//! One writer per book directory at a time: a `fad` daemon for its whole
//! life, or one direct `fa` command for its duration. The lease is an OS
//! advisory lock on `<book>/<lease>` (the name comes from
//! `registries/verbs.toml` `[daemon] lease`), taken with
//! [`std::fs::File::try_lock`]. The operating system releases it when the
//! holding process exits for any reason, so a crashed writer never leaves a
//! lease behind and nothing has to be cleaned up. The file's text is only a
//! note for messages ("who holds it"); the lock is the lease.
//!
//! Commands started at the same moment take turns: a command holds the lease
//! only until it is done, so another one waits for it
//! ([`Lease::acquire_in_turn`]). A `fad` keeps the lease and answers at its
//! socket, so nobody waits for that. Only a caller that holds no lease of its
//! own may wait: two commands then never wait for each other.
//!
//! Inspection and publication share the locked descriptor. Unix leases must
//! have exactly one link and retain their path identity and mode 0600. The
//! book directory must remain trusted: an advisory lock cannot stop an actor
//! with directory-write authority from unlinking an active lease.

use std::fs::{File, OpenOptions, TryLockError};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use fa_journal::{Refusal, exit};

mod checked;

/// The refusal catalog code for a held writer lease (plan Appendix D).
pub const LEASE_HELD: &str = "FA-REF-018";

/// How long a command waits for the commands before it.
const TURN_LIMIT: Duration = Duration::from_secs(30);

/// A note is empty while its holder is writing it, which takes a moment. One
/// that stays unreadable names nobody worth a longer wait.
const UNNAMED_LIMIT: Duration = Duration::from_secs(1);

/// The pause before a waiting command looks at the lease again.
const TURN_PAUSE: Duration = Duration::from_millis(25);

/// How often [`Lease::acquire`] tries again, a millisecond apart, when only
/// somebody reading the note was in the way.
const READER_RETRIES: u32 = 1_000;

/// One command's wait for its turn: the pauses it has made so far.
#[derive(Default)]
struct Turn {
    waited: Duration,
}

impl Turn {
    /// Pause once for `holder` and say so, or say that waiting for it any
    /// longer is no use.
    fn wait(&mut self, holder: &str) -> bool {
        let limit = if holder.is_empty() {
            UNNAMED_LIMIT
        } else if Lease::is_command(holder) {
            TURN_LIMIT
        } else {
            return false;
        };
        if self.waited >= limit {
            return false;
        }
        std::thread::sleep(TURN_PAUSE);
        self.waited += TURN_PAUSE;
        true
    }
}

/// A held writer lease. Dropping it (or the process ending) releases it.
#[derive(Debug)]
pub struct Lease {
    file: File,
    path: PathBuf,
}

/// Why a lease could not be taken.
#[derive(Debug)]
pub enum LeaseError {
    /// Another writer holds it; `holder` is its note, when readable.
    Held { path: PathBuf, holder: String },
    Io {
        path: PathBuf,
        error: std::io::Error,
    },
}

impl core::fmt::Display for LeaseError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Held { path, holder } => write!(
                f,
                "the book's writer lease {} is held ({})",
                path.display(),
                if holder.is_empty() {
                    "holder unknown"
                } else {
                    holder.as_str()
                }
            ),
            Self::Io { path, error } => write!(f, "{}: {error}", path.display()),
        }
    }
}

impl LeaseError {
    /// The structured refusal for a held lease (exit 6, conflict).
    #[must_use]
    pub fn refusal(&self, dir: &Path) -> Refusal {
        Refusal::new(
            LEASE_HELD,
            exit::CONFLICT,
            self.to_string(),
            "plan §5.10 (one writer per book) · Appendix D FA-REF-018",
            format!(
                "`fa` routes through a serving fad by itself and waits up to {} s for another command; retry when the holder is done, or see `fad status --book {}`",
                TURN_LIMIT.as_secs(),
                dir.display()
            ),
        )
    }
}

fn io_error(path: &Path) -> impl FnOnce(std::io::Error) -> LeaseError + '_ {
    move |error| LeaseError::Io {
        path: path.to_path_buf(),
        error,
    }
}

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const O_NOFOLLOW_FLAG: i32 = 0x0100 | 0x0004; // O_NOFOLLOW | O_NONBLOCK

#[cfg(target_os = "linux")]
const O_NOFOLLOW_FLAG: i32 = 0x20000 | 0x0800; // O_NOFOLLOW | O_NONBLOCK

pub(crate) fn apply_no_follow(opts: &mut OpenOptions) -> &mut OpenOptions {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(O_NOFOLLOW_FLAG);
    }
    opts
}

/// Query `symlink_metadata` through `asupersync`'s filesystem (`UnixVfs`).
fn vfs_symlink_metadata(path: &Path) -> std::io::Result<asupersync::fs::Metadata> {
    use asupersync::fs::{UnixVfs, Vfs};
    let runtime = asupersync::runtime::RuntimeBuilder::new()
        .build()
        .map_err(|e| std::io::Error::other(format!("runtime: {e:?}")))?;
    runtime.block_on(UnixVfs.symlink_metadata(path))
}

fn validate_lease_file_name(path: &Path, lease_file: &str) -> Result<(), LeaseError> {
    use std::path::Component;
    let mut components = Path::new(lease_file).components();
    let valid = matches!(components.next(), Some(Component::Normal(_)))
        && components.next().is_none()
        && Path::new(lease_file)
            .extension()
            .is_some_and(|ext| ext == "lease");
    if !valid {
        return Err(LeaseError::Io {
            path: path.to_path_buf(),
            error: std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("`{lease_file}` is not a valid writer lease file name"),
            ),
        });
    }
    Ok(())
}

fn is_existing_lease_note(text: &[u8]) -> bool {
    if text.is_empty() {
        return true;
    }
    let Ok(s) = core::str::from_utf8(text) else {
        return false;
    };
    s.strip_suffix('\n').is_some_and(valid_holder_note)
}

// The next writer must recognize every note we publish. The 256-byte
// on-disk limit includes the newline added by acquire.
fn valid_holder_note(line: &str) -> bool {
    if line.len() >= 256 || line.contains(['\n', '\r', '\0']) {
        return false;
    }
    line.starts_with("fa pid=")
        || line.starts_with("fad pid=")
        || line.starts_with("fa-mcp pid=")
        || line.ends_with(" writer")
        || line.ends_with(" creator")
}

impl Lease {
    /// True when `dir` is a real (non-symlink) directory containing a real
    /// (non-symlink) `store` directory created at book genesis.
    #[must_use]
    pub fn is_book_dir(dir: &Path) -> bool {
        let Ok(dir_meta) = vfs_symlink_metadata(dir) else {
            return false;
        };
        if dir_meta.is_symlink() || !dir_meta.is_dir() {
            return false;
        }
        let Ok(store_meta) = vfs_symlink_metadata(&dir.join("store")) else {
            return false;
        };
        !store_meta.is_symlink() && store_meta.is_dir()
    }

    /// True when `dir` is a real (non-symlink) directory that is either empty
    /// or contains only `lease_file` (an uninitialized genesis directory).
    #[must_use]
    pub fn is_empty_or_lease_only(dir: &Path, lease_file: &str) -> bool {
        let Ok(dir_meta) = vfs_symlink_metadata(dir) else {
            return false;
        };
        if dir_meta.is_symlink() || !dir_meta.is_dir() {
            return false;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            return false;
        };
        for entry in entries {
            let Ok(entry) = entry else {
                return false;
            };
            if entry.file_name() != std::ffi::OsStr::new(lease_file) {
                return false;
            }
        }
        true
    }

    /// Take the lease of the book directory `dir` (which must exist) without
    /// waiting. The holder's note must be a single line of at most 255 bytes
    /// beginning with `fa pid=`, `fad pid=` or `fa-mcp pid=`, or ending in
    /// ` writer` or ` creator`.
    pub fn acquire(dir: &Path, lease_file: &str, note: &str) -> Result<Self, LeaseError> {
        let path = dir.join(lease_file);
        validate_lease_file_name(&path, lease_file)?;
        if !valid_holder_note(note) {
            return Err(LeaseError::Io {
                path,
                error: std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "invalid writer lease holder note",
                ),
            });
        }

        let dir_meta = vfs_symlink_metadata(dir).map_err(io_error(&path))?;
        if dir_meta.is_symlink() || !dir_meta.is_dir() {
            return Err(LeaseError::Io {
                path,
                error: std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "{} is not a real directory (symlinks are refused)",
                        dir.display()
                    ),
                ),
            });
        }
        if let Some(holder) = Self::holder(dir, lease_file) {
            return Err(LeaseError::Held { path, holder });
        }
        if !Self::is_book_dir(dir) && !Self::is_empty_or_lease_only(dir, lease_file) {
            return Err(LeaseError::Io {
                path,
                error: std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "{} is not a FrankenAccounting book directory",
                        dir.display()
                    ),
                ),
            });
        }

        let mut file = checked::open_writer(&path).map_err(io_error(&path))?;

        let mut retries = 0;
        loop {
            match file.try_lock() {
                Ok(()) => break,
                Err(TryLockError::WouldBlock) => {}
                Err(TryLockError::Error(error)) => return Err(LeaseError::Io { path, error }),
            }
            // Whoever reads the note (`Self::holder`) shares the lock for a
            // moment. If it can be shared now, no writer holds it, and the
            // note is only what the last one left behind.
            if retries < READER_RETRIES && file.try_lock_shared().is_ok() {
                file.unlock().map_err(io_error(&path))?;
                retries += 1;
                std::thread::sleep(Duration::from_millis(1));
                continue;
            }
            checked::validate_file(&path, &file).map_err(io_error(&path))?;
            return Err(LeaseError::Held {
                holder: checked::holder_note(&mut file),
                path,
            });
        }
        checked::inspect_locked(&path, &mut file).map_err(io_error(&path))?;
        file.set_len(0).map_err(io_error(&path))?;
        file.seek(SeekFrom::Start(0)).map_err(io_error(&path))?;
        file.write_all(format!("{note}\n").as_bytes())
            .map_err(io_error(&path))?;
        file.flush().map_err(io_error(&path))?;
        checked::validate_file(&path, &file).map_err(io_error(&path))?;
        Ok(Self { file, path })
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The note of whoever holds `dir`'s lease now, or `None` when it is free.
    #[must_use]
    pub fn holder(dir: &Path, lease_file: &str) -> Option<String> {
        let path = dir.join(lease_file);
        validate_lease_file_name(&path, lease_file).ok()?;
        let mut file = checked::open_reader(&path).ok()?;
        match file.try_lock_shared() {
            Ok(()) => {
                // Free: nobody holds it exclusively. Our shared lock ends here.
                let _ = file.unlock();
                None
            }
            Err(TryLockError::WouldBlock) => {
                checked::validate_file(&path, &file).ok()?;
                Some(checked::holder_note(&mut file))
            }
            Err(TryLockError::Error(_)) => None,
        }
    }

    /// Whether a holder's note is that of one command, which lets go of the
    /// lease when it is done. A `fad` keeps it.
    #[must_use]
    pub fn is_command(note: &str) -> bool {
        note.starts_with("fa pid=") || note.starts_with("fa-mcp pid=")
    }

    /// [`Self::acquire`] after the commands before this one: while another
    /// command holds the lease, wait for it, up to `TURN_LIMIT`. Any other
    /// holder is reported at once. The caller must not hold a lease itself.
    pub fn acquire_in_turn(dir: &Path, lease_file: &str, note: &str) -> Result<Self, LeaseError> {
        let mut turn = Turn::default();
        loop {
            // Reading the note is cheap; taking the lease checks the directory.
            if let Some(holder) = Self::holder(dir, lease_file)
                && turn.wait(&holder)
            {
                continue;
            }
            match Self::acquire(dir, lease_file, note) {
                Err(LeaseError::Held { holder, .. }) if turn.wait(&holder) => {}
                other => return other,
            }
        }
    }

    /// [`Self::holder`] once no other command holds the lease, or the command
    /// that still holds it after `TURN_LIMIT`. The caller must not hold a
    /// lease itself.
    #[must_use]
    pub fn holder_in_turn(dir: &Path, lease_file: &str) -> Option<String> {
        let mut turn = Turn::default();
        loop {
            match Self::holder(dir, lease_file) {
                Some(holder) if turn.wait(&holder) => {}
                other => return other,
            }
        }
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        // Closing the file releases the lock too; unlocking first makes the
        // release immediate even if the descriptor were shared.
        let _ = self.file.unlock();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("fa-lease-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&d).expect("temp dir");
        d
    }

    #[test]
    fn one_holder_at_a_time_and_release_on_drop() {
        let d = dir("exclusive");
        assert_eq!(Lease::holder(&d, "fad.lease"), None);
        let first = Lease::acquire(&d, "fad.lease", "first writer").expect("free lease");
        // A second open file description in the same process is refused, as
        // another process would be.
        let second = Lease::acquire(&d, "fad.lease", "second writer");
        assert!(
            matches!(&second, Err(LeaseError::Held { holder, .. }) if holder == "first writer"),
            "{second:?}"
        );
        assert_eq!(
            Lease::holder(&d, "fad.lease").as_deref(),
            Some("first writer")
        );
        let refusal = second.err().map(|e| e.refusal(&d));
        assert_eq!(
            refusal.as_ref().map(|r| (r.code, r.exit)),
            Some((LEASE_HELD, exit::CONFLICT))
        );
        drop(first);
        assert_eq!(Lease::holder(&d, "fad.lease"), None);
        let third = Lease::acquire(&d, "fad.lease", "third writer").expect("released");
        assert_eq!(third.path(), d.join("fad.lease"));
    }

    #[test]
    fn a_command_waits_for_another_command_but_not_for_a_fad() {
        let d = dir("in-turn");
        for note in ["fa pid=1", "fa-mcp pid=1"] {
            let running = Lease::acquire(&d, "fad.lease", note).expect("free lease");
            let next = std::thread::scope(|scope| {
                let next = scope.spawn(|| {
                    let free = Lease::holder_in_turn(&d, "fad.lease");
                    assert_eq!(free, None, "the wait ends when the command does");
                    Lease::acquire_in_turn(&d, "fad.lease", "fa pid=2").map(drop)
                });
                std::thread::sleep(TURN_PAUSE * 4);
                assert!(!next.is_finished(), "nobody takes a held lease");
                drop(running);
                next.join().expect("the next command")
            });
            assert!(next.is_ok(), "{next:?}");
        }
        // Planted negatives: a holder that keeps the lease is named at once.
        for note in ["fad pid=1", "first writer"] {
            let kept = Lease::acquire(&d, "fad.lease", note).expect("free lease");
            assert!(!Turn::default().wait(note), "{note}");
            assert_eq!(
                Lease::holder_in_turn(&d, "fad.lease").as_deref(),
                Some(note)
            );
            let refused = Lease::acquire_in_turn(&d, "fad.lease", "fa pid=2");
            assert!(
                matches!(&refused, Err(LeaseError::Held { holder, .. }) if holder == note),
                "{refused:?}"
            );
            drop(kept);
        }
        // The wait has an end, and an unreadable note gets only a moment.
        let mut turn = Turn {
            waited: TURN_LIMIT - TURN_PAUSE,
        };
        assert!(!turn.wait(""), "an unreadable note has had its moment");
        assert!(turn.wait("fa pid=1"));
        assert!(!turn.wait("fa pid=1"), "the limit is reached");
        assert!(Turn::default().wait(""));
    }

    #[test]
    fn a_reader_of_the_note_is_no_holder() {
        let d = dir("reader");
        drop(Lease::acquire(&d, "fad.lease", "fad pid=1").expect("free lease"));
        let reader = File::open(d.join("fad.lease")).expect("the lease file");
        reader.lock_shared().expect("shared lock");
        let taken = std::thread::scope(|scope| {
            let next = scope.spawn(|| Lease::acquire(&d, "fad.lease", "next writer").map(drop));
            std::thread::sleep(Duration::from_millis(5));
            reader.unlock().expect("the reader is done");
            next.join().expect("the next writer")
        });
        assert!(taken.is_ok(), "{taken:?}");
    }

    #[test]
    fn a_missing_directory_is_an_io_error_not_a_hold() {
        let d = dir("missing").join("not-there");
        assert!(matches!(
            Lease::acquire(&d, "fad.lease", "missing writer"),
            Err(LeaseError::Io { .. })
        ));
    }
}
