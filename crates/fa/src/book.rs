//! `Book`: the handle to one FrankenAccounting book on FrankenGraphDB.
//!
//! The synchronous production adapter owns an asupersync runtime and root
//! context. Every operation delegates to [`AsyncBook`], narrowing that root
//! to the same purpose contexts that an async or lab caller supplies itself.
//! Database, document storage, keys and entropy belong to the async core.
//!
//! A directory book is `<dir>/store` (the substrate's database directory)
//! plus the key file the operator keeps: three 64-hex lines, mode 0600.

use core::fmt;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use asupersync::fs::{OpenOptions, UnixVfs, Vfs};
use asupersync::io::AsyncWriteExt;
use asupersync::runtime::{Runtime, RuntimeBuilder};
use asupersync::{Budget, Cx};
use fa_journal::blob::DurableDirectory;
use fa_journal::{BookContext, BookSpec, KernelError, Refusal};
use fa_model::{Entry, Erasable, SealKey};
use fa_registers::{BalanceExplanation, TrialBalance};
use fa_time::DateDay;
use fgdb::{DatabaseKeys, MemVfs};
use fgdb_crypto::{CryptoCx, DeterministicEntropy, EntropyError, SystemEntropy, derive_key};
use fgdb_types::context::{CommitCx, PurposeContexts, QueryCx};
use fgdb_types::ids::DatabaseSecurityNamespaceId;
use fgdb_types::{CommitSeq, VId};

use crate::AsyncBook;
use crate::async_book::{rooted_path, sync_file};

type LiveOpWitnessCounts = (u32, u32, u32, u32, u32, u32);

/// fa-notary's strict Ed25519 verification (RFC 8032 §5.1.7), the
/// kernel's verifier for principals' signatures (plan §14.5, fa-kae).
#[derive(Debug)]
pub struct NotaryVerifier;

impl fa_policy::SignatureVerifier for NotaryVerifier {
    fn verify_ed25519(&self, public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
        fa_notary::sign::ed25519::verify(public_key, message, signature).is_ok()
    }
}

/// The one [`NotaryVerifier`] the facade hands the kernel.
pub static PRINCIPAL_SIGNATURES: NotaryVerifier = NotaryVerifier;

/// Public, read-only signing coordinates for one opaque-digest approval.
///
/// This request contains no private material and grants no authority. A client
/// must bind `approval` to its intended book, principal, capability and proposal
/// before signing its domain-separated digest. A changed policy epoch, key or
/// authority is checked again by [`Book::approve_detached`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalSigningRequest {
    pub approval: fa_policy::Approval,
    pub generation: u32,
    pub key_id: [u8; 32],
    pub public_key: [u8; 32],
}

/// A client's principal key as the kernel's attestation signer (plan
/// §14.5, fa-kae): fa-notary's Ed25519 key, held for one handle's life.
#[derive(Debug)]
pub struct ClientKey(pub(crate) fa_notary::SigningKey);

impl fa_policy::PrincipalSigner for ClientKey {
    fn public_key(&self) -> [u8; 32] {
        self.0.public_key()
    }

    fn sign_ed25519(&self, message: &[u8]) -> [u8; 64] {
        self.0.sign(message)
    }
}

/// The three secrets a book directory needs: the object-identity key, the
/// security namespace, and the data-encryption key (the substrate's
/// `DatabaseKeys`). On disk these are the three 64-hex lines of the key file.
#[derive(Clone)]
pub struct BookKeys {
    pub(crate) inner: DatabaseKeys,
    namespace: [u8; 32],
}

impl BookKeys {
    /// Keys from raw material. The caller owns their entropy and custody.
    pub fn from_raw(k_oid: [u8; 32], namespace: [u8; 32], dek: [u8; 32]) -> Self {
        Self {
            inner: DatabaseKeys::new(k_oid, DatabaseSecurityNamespaceId(namespace), dek),
            namespace,
        }
    }

    /// Deterministic keys for examples and tests. **Never** for a real book:
    /// every byte of every key is `seed`.
    pub fn for_development(seed: u8) -> Self {
        Self::from_raw(
            [seed; 32],
            [seed.wrapping_add(1); 32],
            [seed.wrapping_add(2); 32],
        )
    }

    /// Fresh keys from the entropy capability.
    pub fn generate(entropy: &Entropy) -> Result<Self, BookError> {
        let mut k = [0u8; 32];
        let mut n = [0u8; 32];
        let mut d = [0u8; 32];
        entropy.fill(&mut k)?;
        entropy.fill(&mut n)?;
        entropy.fill(&mut d)?;
        Ok(Self::from_raw(k, n, d))
    }

    /// Write the key file (three 64-hex lines) with mode 0600, refusing to
    /// overwrite an existing one. Both its bytes and its directory entry
    /// are durable before this returns.
    pub fn save(&self, path: &Path) -> Result<(), BookError> {
        let (runtime, root) = Book::runtime_and_root()?;
        let cx = PurposeContexts::narrow_runtime_root(&root);
        runtime.block_on(self.save_with_vfs(&cx.commit(), &UnixVfs, path))
    }

    /// Save through the caller's filesystem and commit context. The parent
    /// must exist; its whole ancestor chain is fenced, including directories
    /// the caller created before this operation. This also covers a key file
    /// kept outside the book directory.
    pub async fn save_with_vfs<V: Vfs + Clone>(
        &self,
        cx: &CommitCx,
        vfs: &V,
        path: &Path,
    ) -> Result<(), BookError> {
        cx.checkpoint().map_err(BookError::Context)?;
        let path = rooted_path(path);
        let parent = path.parent().ok_or_else(|| {
            BookError::Io(
                path.clone(),
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "key path has no parent"),
            )
        })?;
        let name = path.file_name().ok_or_else(|| {
            BookError::Io(
                path.clone(),
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "key path has no file name",
                ),
            )
        })?;
        // `file_name` normalizes trailing separators and `.` components. They
        // designate a directory to the filesystem and must not become a file
        // when we bind the parent to its canonical path.
        if !path
            .as_os_str()
            .as_encoded_bytes()
            .ends_with(name.as_encoded_bytes())
        {
            return Err(BookError::Io(
                path.clone(),
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "key path must end with a file name",
                ),
            ));
        }
        let directory = DurableDirectory::open_existing(cx, vfs.clone(), parent)
            .await
            .map_err(|e| BookError::Io(parent.to_path_buf(), e))?;
        let path = directory.path().join(name);
        let text = format!(
            "{}\n{}\n{}\n",
            hex(self.inner.k_oid()),
            hex(&self.namespace()),
            hex(self.inner.dek())
        );
        let opts = OpenOptions::new().write(true).create_new(true);
        #[cfg(unix)]
        let opts = opts.mode(0o600);
        cx.with_restriction_async(async {
            let mut file = match vfs.open(&path, &opts).await {
                Ok(file) => file,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    return Err(BookError::KeyFile(format!(
                        "{} already exists; keys are never overwritten",
                        path.display()
                    )));
                }
                Err(e) => return Err(BookError::Io(path.clone(), e)),
            };
            file.write_all(text.as_bytes())
                .await
                .map_err(|e| BookError::Io(path.clone(), e))?;
            sync_file(&mut file)
                .await
                .map_err(|e| BookError::Io(path.clone(), e))?;
            cx.checkpoint().map_err(BookError::Context)?;
            let mut handle = vfs
                .open(directory.path(), &OpenOptions::new().read(true))
                .await
                .map_err(|e| BookError::Io(directory.path().to_path_buf(), e))?;
            sync_file(&mut handle)
                .await
                .map_err(|e| BookError::Io(directory.path().to_path_buf(), e))?;
            Ok(())
        })
        .await
    }

    /// Validate that `(mode, file_uid)` satisfies the 0600 / same-UID key-file
    /// invariant (plan §15.3, Appendix H R-KEY; bead fa-1jcl).
    pub fn verify_mode_and_owner(
        path: &Path,
        mode: u32,
        file_uid: u32,
        process_uid: u32,
    ) -> Result<(), BookError> {
        let mode_bits = mode & 0o7777;
        if mode_bits & !0o600 != 0 || file_uid != process_uid {
            return Err(BookError::KeyFilePermissions {
                path: path.to_path_buf(),
                mode: mode_bits,
                file_uid,
                process_uid,
            });
        }
        Ok(())
    }

    /// Check that the key file at `path` has mode at most `0600` and is owned
    /// by the current process UID before any key bytes are read.
    pub fn check_permissions(path: &Path) -> Result<(), BookError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let meta = std::fs::metadata(path).map_err(|e| BookError::Io(path.to_path_buf(), e))?;
            let mode = meta.permissions().mode() & 0o7777;
            let file_uid = meta.uid();
            let process_uid =
                current_process_uid().map_err(|e| BookError::Io(path.to_path_buf(), e))?;
            Self::verify_mode_and_owner(path, mode, file_uid, process_uid)?;
        }
        Ok(())
    }

    /// Read a key file written by [`BookKeys::save`].
    pub fn load(path: &Path) -> Result<Self, BookError> {
        let (runtime, root) = Book::runtime_and_root()?;
        let cx = PurposeContexts::narrow_runtime_root(&root);
        runtime.block_on(Self::load_with_vfs(&cx.query(), &UnixVfs, path))
    }

    /// Read keys through the caller's filesystem and read context.
    pub async fn load_with_vfs<V: Vfs>(
        cx: &QueryCx,
        vfs: &V,
        path: &Path,
    ) -> Result<Self, BookError> {
        cx.checkpoint().map_err(BookError::Context)?;
        let raw_path = path;
        let path = rooted_path(path);
        let meta = cx
            .with_restriction_async(vfs.metadata(&path))
            .await
            .map_err(|e| BookError::Io(raw_path.to_path_buf(), e))?;
        #[cfg(unix)]
        {
            let mode = meta.permissions().mode() & 0o7777;
            let process_uid =
                current_process_uid().map_err(|e| BookError::Io(raw_path.to_path_buf(), e))?;
            let file_uid = std::fs::metadata(&path).map_or(process_uid, |os_meta| {
                use std::os::unix::fs::MetadataExt;
                os_meta.uid()
            });
            Self::verify_mode_and_owner(raw_path, mode, file_uid, process_uid)?;
        }
        let text = cx
            .with_restriction_async(vfs.read_to_string(&path))
            .await
            .map_err(|e| BookError::Io(raw_path.to_path_buf(), e))?;
        let lines: Vec<&str> = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        if lines.len() != 3 {
            return Err(BookError::KeyFile(format!(
                "{}: expected three 64-hex lines, found {}",
                raw_path.display(),
                lines.len()
            )));
        }
        let parse = |l: &str, what: &str| {
            unhex(l).ok_or_else(|| {
                BookError::KeyFile(format!(
                    "{}: {what} is not 64 hex characters",
                    raw_path.display()
                ))
            })
        };
        Ok(Self::from_raw(
            parse(lines[0], "k_oid")?,
            parse(lines[1], "namespace")?,
            parse(lines[2], "dek")?,
        ))
    }

    fn namespace(&self) -> [u8; 32] {
        self.namespace
    }

    /// The book key erasable fields without a subject are sealed under:
    /// `KDF(DEK, "fa:erasable:book:v1")`, domain-separated from every
    /// substrate use of the DEK.
    pub(crate) fn seal_key(&self) -> SealKey {
        SealKey(derive_key("fa:erasable:book:v1", self.inner.dek()))
    }

    /// The book's checkpoint signing key (plan §13.2): an Ed25519 seed
    /// `KDF(k_oid ‖ namespace, "fa:checkpoint-signing-seed:v1")`, so the key
    /// file format is unchanged and the signing key is domain-separated
    /// from every other use of the book's secrets.
    pub(crate) fn checkpoint_signing_key(&self) -> fa_notary::SigningKey {
        let mut material = [0u8; 64];
        material[..32].copy_from_slice(self.inner.k_oid());
        material[32..].copy_from_slice(&self.namespace);
        let mut seed = derive_key("fa:checkpoint-signing-seed:v1", &material);
        let key = fa_notary::SigningKey::from_seed(&seed);
        fgdb_crypto::zeroize::scrub_slice(&mut material);
        fgdb_crypto::zeroize::scrub_slice(&mut seed);
        key
    }

    /// The book's per-checkpoint totals-index secret `K_book` (`fa-r8zg.55`):
    /// `KDF(k_oid ‖ namespace, "fa:totals-book-key:v1")`, keeping the key file
    /// format unchanged and domain-separated from every other use of the book's
    /// secrets. Never handed out directly; only per-checkpoint derived keys
    /// `K_c` leave the book, and only alongside a complete prefix.
    #[allow(dead_code)]
    pub(crate) fn totals_book_key(&self) -> [u8; 32] {
        let mut material = [0u8; 64];
        material[..32].copy_from_slice(self.inner.k_oid());
        material[32..].copy_from_slice(&self.namespace);
        let key = derive_key("fa:totals-book-key:v1", &material);
        fgdb_crypto::zeroize::scrub_slice(&mut material);
        key
    }

    /// Deterministic 32-byte owner-authority token derived from the book's keys
    /// (`KDF(k_oid ‖ namespace ‖ dek, "fa:fad-owner-token:v1")`), domain-separated
    /// from every other use of the book's secrets. Proves possession of the key
    /// file to a local `fad` without transmitting raw encryption keys (fa-een).
    #[must_use]
    pub fn owner_token(&self) -> [u8; 32] {
        let mut material = [0u8; 96];
        material[..32].copy_from_slice(self.inner.k_oid());
        material[32..64].copy_from_slice(&self.namespace);
        material[64..].copy_from_slice(self.inner.dek());
        let token = derive_key("fa:fad-owner-token:v1", &material);
        fgdb_crypto::zeroize::scrub_slice(&mut material);
        token
    }
}

impl fmt::Debug for BookKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Keys are never printed, even in debug output.
        f.write_str("BookKeys(<redacted>)")
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, chunk) in s.as_bytes().chunks(2).enumerate() {
        let hi = (chunk[0] as char).to_digit(16)?;
        let lo = (chunk[1] as char).to_digit(16)?;
        out[i] = (hi * 16 + lo) as u8;
    }
    Some(out)
}

/// Where a book's salts and nonces come from.
pub enum Entropy {
    /// The operating system's entropy: every real book.
    Production(CryptoCx<SystemEntropy>),
    /// A seeded stream: examples, tests, and the lab runtime.
    Deterministic(CryptoCx<DeterministicEntropy>),
}

impl Entropy {
    #[must_use]
    pub fn production() -> Self {
        Self::Production(CryptoCx::production())
    }

    #[must_use]
    pub fn deterministic(seed: u64) -> Self {
        Self::Deterministic(CryptoCx::new(DeterministicEntropy::for_test(seed)))
    }

    pub fn fill(&self, dest: &mut [u8]) -> Result<(), EntropyError> {
        match self {
            Self::Production(c) => c.fill_secret(dest),
            Self::Deterministic(c) => c.fill_secret(dest),
        }
    }
}

impl fmt::Debug for Entropy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Production(_) => "Entropy::Production",
            Self::Deterministic(_) => "Entropy::Deterministic",
        })
    }
}

/// The refusal catalog code for an insecure key file (mode wider than 0600 or
/// owner UID mismatch; plan §15.3, Appendix H R-KEY; bead fa-1jcl).
pub const KEY_FILE_PERMISSIONS: &str = "FA-REF-155";

#[cfg(unix)]
fn current_process_uid() -> std::io::Result<u32> {
    use std::sync::OnceLock;
    static UID: OnceLock<u32> = OnceLock::new();
    if let Some(&uid) = UID.get() {
        return Ok(uid);
    }
    let (a, _b) = asupersync::net::unix::UnixStream::pair()?;
    let uid = a.peer_cred()?.uid;
    let _ = UID.set(uid);
    Ok(uid)
}

/// Errors a `Book` can return. Each maps to one exit-code class in the CLI
/// contract (plan Appendix D): `Runtime`, `Open`, `Io`, `KeyFile`,
/// `KeyFilePermissions`, and `NoBook` are environment errors (4). A retained
/// register-cell capacity diagnosis is a catalog law refusal (3); other storage
/// failures remain foundation errors (5). Ordinary posting refusals are the
/// `Err` of the inner result each method returns.
#[derive(Debug)]
pub enum BookError {
    Runtime(String),
    Context(Box<asupersync::error::Error>),
    Open(fgdb::OpenError),
    Io(PathBuf, std::io::Error),
    KeyFile(String),
    /// The key file has mode wider than 0600 or its owner UID differs from the
    /// process UID (plan §15.3, Appendix H R-KEY; bead fa-1jcl).
    KeyFilePermissions {
        path: PathBuf,
        mode: u32,
        file_uid: u32,
        process_uid: u32,
    },
    /// The store opened but holds no book (genesis never ran).
    NoBook,
    Kernel(KernelError),
    Registers(fa_registers::RegisterError),
    Registry(fa_registry::RegistryError),
    Entropy(EntropyError),
    /// This host's clock could not be read (plan §7.1a).
    Clock(crate::clock::ClockError),
    /// The substrate refused a native read needed by a report certificate.
    CertifiedRead(fgdb::QueryError),
    /// A Lantern procedure refused or failed outside the kernel, registers
    /// and registry (those map to their own variants).
    Lantern(fa_lantern::LanternError),
}

impl BookError {
    /// The exit class (plan §15.3).
    #[must_use]
    pub fn exit(&self) -> u8 {
        if let Some(refusal) = self.refusal() {
            return refusal.exit;
        }
        match self {
            Self::Kernel(KernelError::EngagementSourceChanged { .. })
            | Self::Registers(fa_registers::RegisterError::Kernel(
                KernelError::EngagementSourceChanged { .. },
            ))
            | Self::Lantern(
                fa_lantern::LanternError::Kernel(KernelError::EngagementSourceChanged { .. })
                | fa_lantern::LanternError::Register(fa_registers::RegisterError::Kernel(
                    KernelError::EngagementSourceChanged { .. },
                )),
            ) => fa_journal::exit::REFUSAL,
            Self::Registers(fa_registers::RegisterError::StaleFold)
            | Self::Lantern(fa_lantern::LanternError::Register(
                fa_registers::RegisterError::StaleFold,
            )) => fa_journal::exit::CONFLICT,
            Self::Registers(
                fa_registers::RegisterError::Capacity(_) | fa_registers::RegisterError::Overflow,
            )
            | Self::Lantern(fa_lantern::LanternError::Register(
                fa_registers::RegisterError::Capacity(_) | fa_registers::RegisterError::Overflow,
            )) => fa_journal::exit::REFUSAL,
            Self::Registers(fa_registers::RegisterError::InvalidSelection(_))
            | Self::Lantern(
                fa_lantern::LanternError::Unregistered { .. }
                | fa_lantern::LanternError::Parameter { .. }
                | fa_lantern::LanternError::Register(fa_registers::RegisterError::InvalidSelection(
                    _,
                )),
            ) => fa_journal::exit::USAGE,
            Self::Lantern(
                fa_lantern::LanternError::Overflow(_)
                | fa_lantern::LanternError::Money(_)
                | fa_lantern::LanternError::BudgetExhausted { .. }
                | fa_lantern::LanternError::NotTested { .. }
                | fa_lantern::LanternError::RoleUnassigned { .. }
                | fa_lantern::LanternError::CalibrationOverlap { .. }
                | fa_lantern::LanternError::SecondUnitVersion { .. },
            ) => fa_journal::exit::REFUSAL,
            Self::Runtime(_)
            | Self::Open(_)
            | Self::Io(..)
            | Self::KeyFile(_)
            | Self::KeyFilePermissions { .. }
            | Self::Clock(_)
            | Self::NoBook => fa_journal::exit::ENVIRONMENT,
            Self::Context(_)
            | Self::Kernel(_)
            | Self::Registers(_)
            | Self::Registry(_)
            | Self::Entropy(_)
            | Self::CertifiedRead(_)
            | Self::Lantern(_) => fa_journal::exit::FOUNDATION,
        }
    }

    /// When the error corresponds to a typed catalog refusal (e.g.
    /// `FA-REF-155` key-file permissions, exit 4; `FA-REF-188` native read
    /// budget exceeded, exit 3; `FA-REF-100`/`FA-REF-201` substrate row or
    /// transaction budget limits), return the structured [`Refusal`].
    #[must_use]
    pub fn refusal(&self) -> Option<Refusal> {
        match self {
            Self::Kernel(error)
            | Self::Registers(fa_registers::RegisterError::Kernel(error))
            | Self::Lantern(
                fa_lantern::LanternError::Kernel(error)
                | fa_lantern::LanternError::Register(fa_registers::RegisterError::Kernel(error)),
            ) => kernel_refusal(error),
            Self::CertifiedRead(error) => certified_read_budget_refusal(error),
            Self::Registers(
                fa_registers::RegisterError::Missing(refusal)
                | fa_registers::RegisterError::Unvalued(refusal),
            )
            | Self::Lantern(fa_lantern::LanternError::Register(
                fa_registers::RegisterError::Missing(refusal)
                | fa_registers::RegisterError::Unvalued(refusal),
            )) => Some((**refusal).clone()),
            Self::Registers(fa_registers::RegisterError::Capacity(diagnosis))
            | Self::Lantern(fa_lantern::LanternError::Register(
                fa_registers::RegisterError::Capacity(diagnosis),
            )) => Some(diagnosis.refusal()),
            Self::Registers(fa_registers::RegisterError::PendingHoldLimit { period, count })
            | Self::Lantern(fa_lantern::LanternError::Register(
                fa_registers::RegisterError::PendingHoldLimit { period, count },
            )) => Some(
                Refusal::new(
                    fa_journal::refusal::code::REGISTER_CAPACITY,
                    fa_journal::exit::REFUSAL,
                    format!(
                        "period `{period}` has {count} unresolved holds and its register snapshot can carry at most {}",
                        fa_model::limits::MAX_BATCH_ENTRIES
                    ),
                    "plan §5.4; limits.toml max_batch_entries (period unresolved-hold snapshot capacity)",
                    format!(
                        "resolve pending holds in period `{period}` down to at most {} (via `fa resolve` or `fa sweep expiry`), then retry register maintenance",
                        fa_model::limits::MAX_BATCH_ENTRIES
                    ),
                )
                .at("period", period.as_str()),
            ),
            Self::Registers(fa_registers::RegisterError::Write(error))
            | Self::Lantern(fa_lantern::LanternError::Register(
                fa_registers::RegisterError::Write(error),
            )) => substrate_write_refusal(error),
            Self::KeyFilePermissions {
                path,
                mode,
                file_uid,
                process_uid,
            } => {
                let why = if mode & !0o600 != 0 && file_uid != process_uid {
                    format!(
                        "{}: mode 0{:03o} is wider than 0600 and owner uid {file_uid} differs from process uid {process_uid}",
                        path.display(),
                        mode & 0o7777
                    )
                } else if mode & !0o600 != 0 {
                    format!(
                        "{}: mode 0{:03o} is wider than 0600",
                        path.display(),
                        mode & 0o7777
                    )
                } else {
                    format!(
                        "{}: owner uid {file_uid} differs from process uid {process_uid} (mode 0{:03o})",
                        path.display(),
                        mode & 0o7777
                    )
                };
                Some(Refusal::new(
                    KEY_FILE_PERMISSIONS,
                    fa_journal::exit::ENVIRONMENT,
                    why,
                    "plan §15.3 (key-file permissions), Appendix H R-KEY (0600 key file)",
                    format!("chmod 600 {}", path.display()),
                ))
            }
            _ => None,
        }
    }

    /// Actionable recovery hint for CLI, daemon, and MCP surfaces (plan §15.3,
    /// `A6` "errors that name the fix"). Returns `None` for genuine storage,
    /// corruption, or runtime failures where guessing a fix would be misleading.
    #[must_use]
    pub fn fix_hint(&self) -> Option<String> {
        if let Some(refusal) = self.refusal() {
            return Some(refusal.fix);
        }
        match self {
            Self::NoBook => Some(
                "run `fa book create --book <dir> --name <name> --base-unit <unit> --time-zone UTC` first, or pass `--book <existing-dir>`"
                    .into(),
            ),
            Self::KeyFile(_) => Some(
                "verify `--keys <path>` exists, is readable (mode 0600), and contains a valid key file"
                    .into(),
            ),
            Self::Registers(fa_registers::RegisterError::StaleFold)
            | Self::Lantern(fa_lantern::LanternError::Register(
                fa_registers::RegisterError::StaleFold,
            )) => Some(
                "retry against the current book frontier, or pass an explicit `--known-at <seq>`"
                    .into(),
            ),
            Self::Registers(fa_registers::RegisterError::InvalidSelection(_))
            | Self::Lantern(fa_lantern::LanternError::Register(
                fa_registers::RegisterError::InvalidSelection(_),
            )) => Some(
                "check the requested period, account, unit, or `--known-at` sequence with `fa book info --json` and `fa period list --json`"
                    .into(),
            ),
            Self::Registers(fa_registers::RegisterError::Overflow)
            | Self::Lantern(fa_lantern::LanternError::Register(
                fa_registers::RegisterError::Overflow,
            )) => Some(
                "narrow the query scope (period, account, or `--known-at` sequence) so aggregated totals stay within exact i128 range"
                    .into(),
            ),
            Self::Context(_) => Some(
                "retry the command or raise the operation timeout if the request was cancelled"
                    .into(),
            ),
            Self::Lantern(le) => le.fix_hint(),
            _ => None,
        }
    }
}

fn query_budget_detail(error: &fgdb::QueryError) -> Option<String> {
    use fgdb::QueryError;
    use fgdb_gql::GqlQueryError;

    match error {
        QueryError::Refused { source, .. } => query_budget_detail(source),
        QueryError::Pattern(GqlQueryError::Rows(limit))
        | QueryError::Aggregate(GqlQueryError::Rows(limit))
        | QueryError::Set(GqlQueryError::Rows(limit))
        | QueryError::Stream(GqlQueryError::Rows(limit))
        | QueryError::EdgeStream(GqlQueryError::Rows(limit))
        | QueryError::AggregateStream(GqlQueryError::Rows(limit))
        | QueryError::EdgeAggregateStream(GqlQueryError::Rows(limit)) => Some(limit.to_string()),
        QueryError::Pattern(GqlQueryError::Evaluator(limit))
        | QueryError::Aggregate(GqlQueryError::Evaluator(limit))
        | QueryError::Set(GqlQueryError::Evaluator(limit))
        | QueryError::Stream(GqlQueryError::Evaluator(limit))
        | QueryError::EdgeStream(GqlQueryError::Evaluator(limit))
        | QueryError::AggregateStream(GqlQueryError::Evaluator(limit))
        | QueryError::EdgeAggregateStream(GqlQueryError::Evaluator(limit)) => {
            Some(limit.to_string())
        }
        QueryError::TransactionPattern(inner) => match inner.as_ref() {
            GqlQueryError::Rows(limit) => Some(limit.to_string()),
            GqlQueryError::Evaluator(limit) => Some(limit.to_string()),
            _ => None,
        },
        QueryError::TransactionAggregate(inner) => match inner.as_ref() {
            GqlQueryError::Rows(limit) => Some(limit.to_string()),
            GqlQueryError::Evaluator(limit) => Some(limit.to_string()),
            _ => None,
        },
        QueryError::TransactionSet(inner) => match inner.as_ref() {
            GqlQueryError::Rows(limit) => Some(limit.to_string()),
            GqlQueryError::Evaluator(limit) => Some(limit.to_string()),
            _ => None,
        },
        _ => None,
    }
}

/// Classify a native GQL read-budget or evaluator-limit error as a typed
/// `FA-REF-188` refusal (exit 3) rather than a foundation failure (exit 5),
/// while leaving genuine storage/read/interruption errors as `None`
/// (`fa-7mhm`, `fa-vdc`).
pub(crate) fn certified_read_budget_refusal(error: &fgdb::QueryError) -> Option<Refusal> {
    let detail = query_budget_detail(error)?;
    Some(Refusal::new(
        crate::query::code::QUERY_PROFILE,
        fa_journal::exit::REFUSAL,
        format!("certified native read exceeded its registered execution budget ({detail})"),
        "plan §13.6 / §15.5; fa-7mhm / fa-vdc (bounded native closure read budget)",
        format!(
            "narrow the report scope (period, account subtree, effective range, or earlier known-at sequence) so each certified native read stays within CERTIFIED_READ_MAX_RECORDS ({}) and CERTIFIED_READ_MAX_ROWS ({}), or read without a certificate: `fa tb`, or `fa export ndjson` for every leg",
            crate::certificate::CERTIFIED_READ_MAX_RECORDS,
            crate::certificate::CERTIFIED_READ_MAX_ROWS,
        ),
    ))
}

/// Classify kernel errors that correspond to a typed catalog refusal
/// (`FA-REF-176` engagement carry-forward ancestry change, or substrate
/// row-storage / transaction-budget limits under `fa-7mhm`), whether surfaced
/// directly or wrapped inside `fa-registers` or `fa-lantern`.
fn kernel_refusal(error: &KernelError) -> Option<Refusal> {
    if let KernelError::EngagementSourceChanged {
        engagement,
        prior,
        detail,
    } = error
    {
        return Some(Refusal::new(
            fa_journal::refusal::code::CARRY_FORWARD,
            fa_journal::exit::REFUSAL,
            format!(
                "engagement `{engagement}` cannot resolve its carry-forward dispositions against the current ancestry from {:032x}: {detail}",
                prior.0
            ),
            "plan §11.12 (audit.sud source identity and current carry-forward ancestry)",
            format!(
                "review `fa engagement show {engagement:?} --json`; refresh affected carry-forwards oldest ancestor first with `fa engagement carry-forward {engagement:?} --from <reviewed prior engagement code> [--turned-around-source <source engagement>:N]... [--corrected-source <source engagement>:N]... --key <fresh key>`"
            ),
        ));
    }
    substrate_capacity_refusal(error)
}

/// Classify substrate write-admission and partition-root capacity limits as
/// typed catalog refusals (never exit 5 foundation failures), while leaving
/// genuine storage/I/O/corruption write errors as `None` (`fa-7mhm`).
fn substrate_write_refusal(error: &fgdb::WriteError) -> Option<Refusal> {
    use fgdb::WriteError;

    match error {
        WriteError::VertexStorageAdmission { vid, source } => Some(Refusal::new(
            fa_journal::refusal::code::STRUCTURE,
            fa_journal::exit::USAGE,
            format!(
                "vertex {:032x} exceeds the substrate single-row storage limit: {source}",
                vid.0
            ),
            "plan §4.2 / §5.8; fa-7mhm / fa-nd7g (substrate single-row storage bound)",
            "split the payload into smaller entries or chunks, or store oversized attachments via chunked object routes (`fa document add`)",
        )),
        WriteError::EdgeStorageAdmission { eid, source } => Some(Refusal::new(
            fa_journal::refusal::code::STRUCTURE,
            fa_journal::exit::USAGE,
            format!(
                "edge {:032x} exceeds the substrate single-row sidecar storage limit: {source}",
                eid.0
            ),
            "plan §4.2 / §5.8; fa-7mhm (substrate edge-row storage bound)",
            "split the mutation or reduce per-edge properties so each edge sidecar row stays within the substrate row limit",
        )),
        WriteError::RootCapacity(exceeded) => Some(Refusal::new(
            fa_journal::refusal::code::BATCH_BYTE_BUDGET,
            fa_journal::exit::REFUSAL,
            format!("transaction exceeded substrate partition root capacity: {exceeded}"),
            "plan §5.8; fa-7mhm (substrate partition root capacity)",
            "split the batch into smaller commits (`fa batch --intent <batch.json>`) so each commit stays within the partition root reference ceiling",
        )),
        _ => None,
    }
}

/// Classify substrate row-storage and transaction-budget limits as typed
/// catalog refusals (never exit 5 foundation failures), while leaving genuine
/// storage/I/O/corruption errors as `None` (`fa-7mhm`).
fn substrate_capacity_refusal(error: &KernelError) -> Option<Refusal> {
    use fgdb::WriteTxnError;

    match error {
        KernelError::Write(write) | KernelError::Txn(WriteTxnError::Write(write)) => {
            substrate_write_refusal(write)
        }
        KernelError::Txn(WriteTxnError::OrderedWriteBudgetExceeded { limit, required }) => {
            Some(Refusal::new(
                fa_journal::refusal::code::BATCH_BYTE_BUDGET,
                fa_journal::exit::REFUSAL,
                format!(
                    "transaction required {required} ordered write rows, exceeding the substrate limit of {limit}"
                ),
                "plan §5.8; fa-7mhm (substrate ordered write budget)",
                "split the operation into smaller batches (`fa batch --intent <batch.json>`) so each transaction stays within the ordered write budget",
            ))
        }
        KernelError::Txn(WriteTxnError::SavepointLimit { limit }) => Some(Refusal::new(
            fa_journal::refusal::code::BATCH_BYTE_BUDGET,
            fa_journal::exit::REFUSAL,
            format!("transaction reached the substrate savepoint limit of {limit}"),
            "plan §5.8; fa-7mhm (substrate savepoint budget)",
            "split the operation into smaller batches so nested savepoints stay within the substrate limit",
        )),
        _ => None,
    }
}

impl fmt::Display for BookError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Runtime(e) => write!(f, "runtime: {e}"),
            Self::Context(e) => write!(f, "execution context: {e}"),
            Self::Open(e) => write!(f, "open: {e:?}"),
            Self::Io(p, e) => write!(f, "{}: {e}", p.display()),
            Self::KeyFile(e) => write!(f, "key file: {e}"),
            Self::KeyFilePermissions { .. } => {
                if let Some(r) = self.refusal() {
                    write!(f, "{}: {} (fix: {})", r.code, r.message, r.fix)
                } else {
                    write!(f, "key file permissions")
                }
            }
            Self::NoBook => write!(f, "the store holds no book; run `fa book create` first"),
            Self::Kernel(e) => write!(f, "{e}"),
            Self::Registers(e) => write!(f, "{e}"),
            Self::Registry(e) => write!(f, "registry: {e}"),
            Self::Entropy(e) => write!(f, "entropy: {e:?}"),
            Self::Clock(e) => write!(f, "clock: {e}"),
            Self::CertifiedRead(e) => write!(f, "certified report input: {e}"),
            Self::Lantern(e) => write!(f, "procedure: {e}"),
        }
    }
}

impl core::error::Error for BookError {}

impl From<fgdb::OpenError> for BookError {
    fn from(e: fgdb::OpenError) -> Self {
        Self::Open(e)
    }
}
impl From<KernelError> for BookError {
    fn from(e: KernelError) -> Self {
        Self::Kernel(e)
    }
}
impl From<fa_registers::RegisterError> for BookError {
    fn from(e: fa_registers::RegisterError) -> Self {
        Self::Registers(e)
    }
}
impl From<fa_registry::RegistryError> for BookError {
    fn from(e: fa_registry::RegistryError) -> Self {
        Self::Registry(e)
    }
}
impl From<fa_lantern::LanternError> for BookError {
    fn from(e: fa_lantern::LanternError) -> Self {
        match e {
            fa_lantern::LanternError::Kernel(k) => Self::Kernel(k),
            fa_lantern::LanternError::Register(r) => Self::Registers(r),
            fa_lantern::LanternError::Registry(r) => Self::Registry(r),
            other => Self::Lantern(other),
        }
    }
}
impl From<EntropyError> for BookError {
    fn from(e: EntropyError) -> Self {
        Self::Entropy(e)
    }
}

/// The facade's result shape: a failure, or a lawful refusal, or the outcome.
pub type Outcome<T> = Result<Result<T, Refusal>, BookError>;

/// A materialized scenario: the scratch book, its sequence map from the
/// source, and the entries its requests posted, in order.
pub(crate) type ScenarioScratch = (Book, fa_journal::SeqMap, Vec<VId>);

enum Store {
    Memory(AsyncBook<MemVfs>),
    Dir(AsyncBook<UnixVfs>),
    ScratchDir(AsyncBook<MemVfs, UnixVfs>),
}
/// Dispatch to the same async implementation for either production VFS.
macro_rules! with_store {
    ($store:expr, $db:ident => $body:expr) => {
        match $store {
            Store::Memory($db) => $body,
            Store::Dir($db) => $body,
            Store::ScratchDir($db) => $body,
        }
    };
}

/// An evidence bundle and its detached production receipt (plan §13.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProducedBundle {
    /// The deterministic body (`.fab`) and its digest.
    pub bundle: fa_notary::Bundle,
    /// The `ProductionReceipt`'s canonical bytes, signed by the book's key.
    pub receipt: Vec<u8>,
    /// The signed checkpoint the bundle was produced against.
    pub checkpoint: fa_notary::StoredCheckpoint,
    /// The documents its in-scope entries cite, each once, in journal order
    /// (a litigation production numbers them in this order; fa-6l9).
    pub documents: Vec<fa_model::Oid>,
    /// How many of them a connector signed, when the bundle carries no proof
    /// of that because [`BundleExtras::connector_proofs`] was not asked for.
    pub connector_proofs_omitted: usize,
    /// How many of them a document signer signed (`ThirdPartySigned`), when
    /// the bundle carries no proof of that because
    /// [`BundleExtras::signer_proofs`] was not asked for.
    pub signer_proofs_omitted: usize,
    /// How many of them are graded `ThirdPartySigned` with no signature the
    /// book kept (graded before it retained them, fa-r8zg.22). No bundle can
    /// prove who signed these, whatever extras are asked for.
    pub signer_proofs_unretained: usize,
    /// The unsigned FRE 902(11) certification of its entries, when
    /// [`BundleExtras::certification`] asked for one.
    pub certification: Option<fa_notary::Fre90211Certification>,
}

/// The FRE 902(11) certification to make with a bundle (plan §13.4, bead
/// `fa-r8zg.46`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificationRequest {
    pub matter: String,
    /// The documents withheld in full. An entry that cites one is counted
    /// and left out of the certification's schedule.
    pub withheld: BTreeSet<fa_model::Oid>,
    /// Counsel's review of the certification's wording. Without one it says
    /// that counsel has not reviewed it.
    pub counsel_review: Option<fa_notary::CounselReview>,
}

/// What an evidence bundle carries only when asked, because its recipient
/// would learn more than the bundle's scope says, and what is made with it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BundleExtras {
    /// Each in-scope entry's `ProvenanceClosure` as known at the
    /// checkpoint's `through_seq` (`fa:closure:v1`, format 1.3; plan §9.2,
    /// §13.2, bead `fa-ge0y`).
    pub closures: bool,
    /// The signed connector attestation of each cited document
    /// (`fa:connector-attestation:v1`, format 1.4, bead `fa-r8zg.25`). It
    /// names the document's party and account code, and the witness policy
    /// it is checked against names those of every enrolled connector.
    pub connector_proofs: bool,
    /// The signature a document signer made on each cited `ThirdPartySigned`
    /// document, as intake verified it (`fa:document-signature-record:v1`,
    /// format 1.5, bead `fa-r8zg.22`). It names the signer's party, and the
    /// witness policy it is checked against names every enrolled signer's
    /// and connector's.
    pub signer_proofs: bool,
    /// An FRE 902(11) certification of the in-scope entries, returned beside
    /// the bundle. The bundle then carries the clock, principal, assertion and
    /// custody records it states facts from (format 1.6, bead `fa-r8zg.46`),
    /// so that `fa-verify` can recompute it. They name principals, and the
    /// devices and messages the cited documents came from. None is carried
    /// for an entry that cites a document [`CertificationRequest::withheld`]
    /// names; the bundle names that document.
    pub certification: Option<CertificationRequest>,
}

/// A stale plan's intent rehearsed again at the current head
/// ([`Book::replan`], [`Book::replan_replacement`], [`Book::replan_batch`]).
#[derive(Clone, Debug)]
pub struct Replanned<P = fa_intents::PostPlan> {
    pub plan: P,
    /// Which of the stale certificate's bindings differ (for a correction,
    /// in either member), in the order of [`PLAN_BINDINGS`].
    pub changed: Vec<&'static str>,
}

/// The plan bindings [`Replanned::changed`] names, in order.
pub const PLAN_BINDINGS: [&str; 6] = [
    "basis",
    "security_policy_epoch",
    "period",
    "capability",
    "entry",
    "effects",
];

/// One open book.
pub struct Book {
    runtime: Runtime,
    root: Cx,
    store: Store,
    owner_token: [u8; 32],
}

impl Book {
    fn runtime_and_root() -> Result<(Runtime, Cx), BookError> {
        let runtime = RuntimeBuilder::new()
            .build()
            .map_err(|e| BookError::Runtime(format!("{e:?}")))?;
        let root = runtime.request_cx_with_budget(Budget::INFINITE);
        Ok((runtime, root))
    }

    /// Create an in-memory book: open the substrate, journal the book vertex
    /// and its units, and return the handle.
    pub fn create_memory(
        keys: BookKeys,
        spec: BookSpec,
        entropy: Entropy,
    ) -> Result<Self, BookError> {
        let (runtime, root) = Self::runtime_and_root()?;
        let purposes = PurposeContexts::narrow_runtime_root(&root);
        Self::create_memory_with_purposes(runtime, root, &purposes, keys, spec, entropy)
    }

    /// Create an in-memory book under the caller's [`Cx`] (`fa-zc5w`,
    /// plan §15.2, doctrine 3). Cancellation on `cx` is observed before opening
    /// storage and throughout genesis.
    pub fn create_memory_in(
        cx: &Cx,
        keys: BookKeys,
        spec: BookSpec,
        entropy: Entropy,
    ) -> Result<Self, BookError> {
        let purposes = PurposeContexts::narrow_runtime_root(cx);
        purposes.commit().checkpoint().map_err(BookError::Context)?;
        let (runtime, root) = Self::runtime_and_root()?;
        Self::create_memory_with_purposes(runtime, root, &purposes, keys, spec, entropy)
    }

    fn create_memory_with_purposes(
        runtime: Runtime,
        root: Cx,
        purposes: &PurposeContexts,
        keys: BookKeys,
        spec: BookSpec,
        entropy: Entropy,
    ) -> Result<Self, BookError> {
        let owner_token = keys.owner_token();
        let vfs = purposes
            .commit()
            .with_restriction(MemVfs::new)
            .map_err(|e| BookError::Io(PathBuf::from("book"), e))?;
        let core = runtime.block_on(AsyncBook::create_with_vfs(
            purposes,
            vfs,
            Path::new("book"),
            keys,
            spec,
            entropy,
        ))?;
        Ok(Self {
            runtime,
            root,
            store: Store::Memory(core),
            owner_token,
        })
    }

    /// Create a directory book at `<dir>/store` (`dir` is created if absent).
    pub fn create_dir(
        dir: &Path,
        keys: BookKeys,
        spec: BookSpec,
        entropy: Entropy,
    ) -> Result<Self, BookError> {
        let (runtime, root) = Self::runtime_and_root()?;
        let purposes = PurposeContexts::narrow_runtime_root(&root);
        Self::create_dir_with_purposes(runtime, root, &purposes, dir, keys, spec, entropy)
    }

    /// Create a directory book at `<dir>/store` under the caller's [`Cx`]
    /// (`fa-zc5w`, plan §15.2, doctrine 3). Cancellation on `cx` is observed
    /// before touching the filesystem or genesis store.
    pub fn create_dir_in(
        cx: &Cx,
        dir: &Path,
        keys: BookKeys,
        spec: BookSpec,
        entropy: Entropy,
    ) -> Result<Self, BookError> {
        let purposes = PurposeContexts::narrow_runtime_root(cx);
        purposes.commit().checkpoint().map_err(BookError::Context)?;
        let (runtime, root) = Self::runtime_and_root()?;
        Self::create_dir_with_purposes(runtime, root, &purposes, dir, keys, spec, entropy)
    }

    fn create_dir_with_purposes(
        runtime: Runtime,
        root: Cx,
        purposes: &PurposeContexts,
        dir: &Path,
        keys: BookKeys,
        spec: BookSpec,
        entropy: Entropy,
    ) -> Result<Self, BookError> {
        let owner_token = keys.owner_token();
        let core = runtime.block_on(AsyncBook::create_with_vfs(
            purposes,
            UnixVfs::new(),
            dir,
            keys,
            spec,
            entropy,
        ))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
        Ok(Self {
            runtime,
            root,
            store: Store::Dir(core),
            owner_token,
        })
    }

    /// Open the directory book at `<dir>/store`, rebuilding the context from
    /// the spec journaled at genesis.
    pub fn open_dir(dir: &Path, keys: BookKeys, entropy: Entropy) -> Result<Self, BookError> {
        let (runtime, root) = Self::runtime_and_root()?;
        let purposes = PurposeContexts::narrow_runtime_root(&root);
        Self::open_dir_with_purposes(runtime, root, &purposes, dir, keys, entropy)
    }

    /// Open the directory book at `<dir>/store` under the caller's [`Cx`]
    /// (`fa-zc5w`, plan §15.2, doctrine 3). Cancellation on `cx` is observed
    /// before touching the filesystem or store.
    pub fn open_dir_in(
        cx: &Cx,
        dir: &Path,
        keys: BookKeys,
        entropy: Entropy,
    ) -> Result<Self, BookError> {
        let purposes = PurposeContexts::narrow_runtime_root(cx);
        purposes.query().checkpoint().map_err(BookError::Context)?;
        let (runtime, root) = Self::runtime_and_root()?;
        Self::open_dir_with_purposes(runtime, root, &purposes, dir, keys, entropy)
    }

    fn open_dir_with_purposes(
        runtime: Runtime,
        root: Cx,
        purposes: &PurposeContexts,
        dir: &Path,
        keys: BookKeys,
        entropy: Entropy,
    ) -> Result<Self, BookError> {
        if dir.is_dir() && !dir.join("store").is_dir() {
            return Err(BookError::NoBook);
        }
        let owner_token = keys.owner_token();
        let core = runtime.block_on(AsyncBook::open_with_vfs(
            purposes,
            UnixVfs::new(),
            dir,
            keys,
            entropy,
        ))?;
        Ok(Self {
            runtime,
            root,
            store: Store::Dir(core),
            owner_token,
        })
    }

    /// The domain-separated 32-byte owner-authority token derived from the
    /// book's keys (`fa-een`).
    #[must_use]
    pub fn owner_token(&self) -> [u8; 32] {
        self.owner_token
    }

    #[must_use]
    pub fn context(&self) -> &BookContext {
        with_store!(&self.store, core => core.context())
    }

    /// Journaled precision-version cutovers active in this book (`FA-INV-02.unit-version`).
    #[must_use]
    pub fn unit_cutovers(
        &self,
    ) -> &std::collections::BTreeMap<fa_money::UnitId, fa_journal::UnitVersionCutoverRecord> {
        with_store!(&self.store, core => core.unit_cutovers())
    }

    /// The book's immutable genesis functional currency unit.
    #[must_use]
    pub fn base_unit(&self) -> fa_money::UnitId {
        with_store!(&self.store, core => core.base_unit())
    }

    /// The book's immutable genesis opening date, if declared at creation.
    #[must_use]
    pub fn opening_date(&self) -> Option<fa_time::DateDay> {
        with_store!(&self.store, core => core.opening_date())
    }

    /// The book's head: the latest recorded sequence, which a read at head
    /// observes and a write's result follows (the robot envelope's
    /// `coordinate.known_at`, plan Appendix D). Read-only.
    ///
    /// Enforces Doctrine 8 before observing storage: `capability` must belong
    /// to this book, must not be pinned to a historical prefix (`known_at_most`),
    /// and must be current (not expired, not revoked, valid issuance ancestry)
    /// at the observed head.
    pub fn head(&self, capability: &fa_policy::Capability) -> Outcome<CommitSeq> {
        if let Err(denial) = fa_policy::scope(capability, self.context().book_id) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        if let Err(denial) = fa_policy::admit::reach_recorded(capability, fa_policy::Observes::Head)
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        let purposes = self.purposes();
        with_store!(&self.store, core => core.query(&purposes, |db, book| {
            Ok(fa_journal::policy::current_at(db, book, capability)?.map(|current| current.at()))
        }))
    }

    /// Whether this executable knows the symbol table the book was created
    /// with: its own, or one it only added to (plan §4.1 "Symbols"). When it
    /// does not, no report of the book can be certified or replayed. This is
    /// certification's own check, the book's creation record included.
    pub fn knows_symbol_table(&mut self, capability: &fa_policy::Capability) -> Outcome<bool> {
        if let Err(refusal) = self.prepare_report_history(capability.holder(), capability, None)? {
            return Ok(Err(refusal));
        }
        let head = match self.head(capability)? {
            Ok(head) => head,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let purposes = self.purposes();
        with_store!(&self.store, core => core.query(&purposes, |db, book| {
            Ok(Ok(crate::certificate::knows_symbol_table_at(db, book, head)?))
        }))
    }

    /// Crate-internal raw head lookup for already-authorized internal paths
    /// (e.g. an internal scratch fork materialized during scenario replay, or
    /// the optimistic CAS cursor after admission in `retain_draft_diff`).
    pub(crate) fn head_internal(&self) -> Result<CommitSeq, BookError> {
        let purposes = self.purposes();
        with_store!(&self.store, core => core.head(&purposes))
    }

    /// Observe the head of a materialized branch `replay` while enforcing
    /// current authority against this trunk source book (`self`) and verifying
    /// both books share the same logical `book_id` (Doctrine 8).
    pub fn head_for_replay(
        &self,
        replay: &Book,
        capability: &fa_policy::Capability,
    ) -> Outcome<CommitSeq> {
        if let Err(denial) = fa_policy::scope(capability, self.context().book_id) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        if let Err(denial) = fa_policy::admit::reach_recorded(capability, fa_policy::Observes::Head)
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        if let Err(refusal) = self.admit_current(capability)? {
            return Ok(Err(refusal));
        }
        let purposes = self.purposes();
        let source_book = self.context().book_id;
        let replay_book = with_store!(&replay.store, core => core.spec(&purposes))?.book_id;
        if replay.context().book_id != source_book || replay_book != source_book {
            return Ok(Err(fa_journal::policy::refusal(
                &fa_policy::Denial::OutOfScope {
                    caveat: "books",
                    value: "a replay of a different logical book".into(),
                },
            )));
        }
        Ok(Ok(
            with_store!(&replay.store, core => core.head(&replay.purposes()))?,
        ))
    }

    /// Check whether an explicitly requested recorded sequence `seq` is in the
    /// future (beyond this book's current head) under `capability` (Doctrine 8).
    ///
    /// Enforces book scope, `known_at_most` pin (`Observes::At(seq)`), and
    /// current authority before observing storage, and returns only a boolean so
    /// a `known_at_most`-pinned capability never observes the book's head.
    pub fn is_future_recorded_seq(
        &self,
        capability: &fa_policy::Capability,
        seq: CommitSeq,
    ) -> Outcome<bool> {
        if let Err(denial) = fa_policy::scope(capability, self.context().book_id) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        if let Err(denial) =
            fa_policy::admit::reach_recorded(capability, fa_policy::Observes::At(seq))
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        let purposes = self.purposes();
        with_store!(&self.store, core => core.query(&purposes, |db, book| {
            Ok(fa_journal::policy::current_at(db, book, capability)?
                .map(|current| seq > current.at()))
        }))
    }

    /// Resolve a proved export's upper cutoff under `capability`: returns `None`
    /// when `capability` has no `known_at_most` pin, or `Some(pin.min(head))`
    /// after verifying book scope and current authority (Doctrine 8).
    pub fn admit_proof_cutoff(
        &self,
        capability: &fa_policy::Capability,
    ) -> Outcome<Option<CommitSeq>> {
        if let Err(denial) = fa_policy::scope(capability, self.context().book_id) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        let purposes = self.purposes();
        with_store!(&self.store, core => core.query(&purposes, |db, book| {
            Ok(fa_journal::policy::current_at(db, book, capability)?
                .map(|current| capability.known_at_pin().map(|pin| pin.min(current.at()))))
        }))
    }

    /// Execute a closure while observing real substrate point reads, conflict
    /// witnesses, full-table scans, and committed Chronicle `DeltaBatch`
    /// mutations (`fa-0hs4.23`, `fa-0hs4.27`). Returns `(output, (point_reads,
    /// witnesses, cas_moves, edges_written, vertices_written, transactions))`.
    #[doc(hidden)]
    pub fn measure_with_op_witness<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, String>,
    ) -> Result<(T, LiveOpWitnessCounts), String> {
        let (out, counts, _raw) = self.measure_with_op_witness_raw(f)?;
        Ok((out, counts))
    }

    /// [`Self::measure_with_op_witness`] together with the unaggregated
    /// [`fa_journal::op_witness::RawOpCensus`] so scale witnesses can inspect
    /// `vertex_scans`, `scanned_rows`, `edge_scans`, and `scanned_edges`
    /// directly without hiding full-book scans (`fa-0hs4.27`).
    #[doc(hidden)]
    pub fn measure_with_op_witness_raw<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, String>,
    ) -> Result<(T, LiveOpWitnessCounts, fa_journal::op_witness::RawOpCensus), String> {
        let before_seq = with_store!(&self.store, core => core.head(&self.purposes()))
            .map_err(|e| e.to_string())?;
        let guard = fa_journal::op_witness::begin();
        let out = f(self)?;
        let raw = guard.finish();
        let after_seq = with_store!(&self.store, core => core.head(&self.purposes()))
            .map_err(|e| e.to_string())?;

        let mut transactions = 0u32;
        let mut vertices_written = 0u32;
        let mut edges_written = 0u32;
        let mut cas_moves = 0u32;
        if after_seq > before_seq {
            with_store!(&self.store, core => {
                let batches = core.db.delta_since(before_seq).map_err(|e| format!("{e:?}"))?;
                for batch in batches {
                    let seq = batch.commit_seq();
                    if seq <= before_seq || seq > after_seq {
                        continue;
                    }
                    transactions = transactions.saturating_add(1);
                    let prev_seq = CommitSeq(seq.0.saturating_sub(1));
                    let mut register_cells_moved = std::collections::BTreeSet::new();
                    let mut non_register_cas = std::collections::BTreeSet::new();
                    for coord in batch.coordinate_entries() {
                        for row in &coord.rows {
                            match row {
                                fgdb_delta_types::DeltaRow::CreateVertex { .. } => {
                                    vertices_written = vertices_written.saturating_add(1);
                                }
                                fgdb_delta_types::DeltaRow::CreateEdge { .. } => {
                                    edges_written = edges_written.saturating_add(1);
                                }
                                fgdb_delta_types::DeltaRow::Property {
                                    elem: fgdb_delta_types::ElementId::Vertex(vid),
                                    property: prop_key,
                                    before,
                                    after,
                                } => {
                                    let prop = *prop_key;
                                    if prop == fa_model::symbols::property::GENERATION
                                        || prop == fa_model::symbols::property::STATE
                                        || prop == fa_model::symbols::property::ACCUMULATOR_HEAD
                                        || prop == fa_model::symbols::property::APPLIED
                                    {
                                        let existed = core
                                            .db
                                            .vertex_at(*vid, prev_seq)
                                            .map_err(|e| e.to_string())?
                                            .is_some();
                                        if existed {
                                            non_register_cas.insert((*vid, prop));
                                        }
                                    } else if (prop == fa_model::symbols::property::ENTRY_COUNT
                                        || prop == fa_model::symbols::property::PENDING_COUNT)
                                        && before.is_some()
                                        && before != after
                                    {
                                        register_cells_moved.insert(*vid);
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    let batch_cas = u32::try_from(non_register_cas.len() + register_cells_moved.len())
                        .unwrap_or(u32::MAX);
                    cas_moves = cas_moves.saturating_add(batch_cas);
                }
                Ok::<(), String>(())
            })?;
        }

        let verify_reads = raw
            .verify_cells_checked
            .saturating_add(raw.verify_legs_folded)
            .checked_div(raw.verify_cells_checked)
            .unwrap_or(0);
        // For verify_per_cell, `operation_costs.toml` tracks the per-cell unit
        // ratio while `raw` exposes the full-book refold scans. For
        // query_procedure, `operation_costs.toml` specifies 1 snapshot frontier
        // read (`raw.vertex_scans`), while `raw.scanned_rows` exposes the full
        // row count. For every O(1) write/maintenance operation, ANY vertex or
        // edge scan directly inflates `point_reads` by the scanned row/edge
        // count and trips `WitnessDrift` loudly.
        let point_reads = if raw.verify_cells_checked > 0 {
            verify_reads
        } else if raw.snapshot_frontier_scans > 0
            && raw.point_reads == 0
            && raw.register_cell_touches == 0
        {
            raw.vertex_scans.saturating_add(raw.scanned_edges)
        } else {
            raw.point_reads
                .saturating_add(raw.register_cell_touches)
                .saturating_add(raw.scanned_rows)
                .saturating_add(raw.scanned_edges)
        };
        let witnesses = raw.witnesses;
        Ok((
            out,
            (
                point_reads,
                witnesses,
                cas_moves,
                edges_written,
                vertices_written,
                transactions,
            ),
            raw,
        ))
    }

    /// Execute a real full-frontier `Database::vertices_at` scan on this book's
    /// substrate and record its scanned row count in the active operation
    /// witness (`fa-0hs4.23` falsifiability probe).
    #[doc(hidden)]
    pub fn inject_vertex_scan_for_test(&self) -> Result<usize, BookError> {
        with_store!(&self.store, core => {
            let frontier = core.db.frontier().map_err(KernelError::from)?;
            let rows = fa_journal::op_witness::vertices_at(&core.db, frontier)
                .map_err(KernelError::from)?;
            Ok(rows.len())
        })
    }

    fn purposes(&self) -> PurposeContexts {
        PurposeContexts::narrow_runtime_root(&self.root)
    }

    /// Seal a description or memo under the book key with fresh salt and nonce.
    pub fn seal_text(&self, text: &str) -> Result<Erasable<String>, BookError> {
        with_store!(&self.store, core => core.seal_text(&self.purposes(), text))
    }

    /// Read `oid` as `capability` may see it: the verified bytes when it
    /// reveals them or nothing is privileged, otherwise the redacted view.
    /// Document bytes have no ungated facade method (FA-INV-10, plan §9.6).
    ///
    /// ```
    /// let _ = fa::Book::read_document_for;
    /// ```
    ///
    /// ```compile_fail,E0599
    /// let _ = fa::Book::read_document;
    /// ```
    pub fn read_document_for(
        &mut self,
        capability: &fa_journal::Capability,
        oid: &fa_model::Oid,
    ) -> Outcome<fa_journal::DocumentRead> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.read_document_for(
            &purposes, capability, oid,
        )))
    }

    /// The document's public commitment, without reading its byte payload.
    /// This is an identity-checked mirror for citation completion, not a
    /// payload verification; the posting kernel verifies cited documents.
    ///
    /// ```
    /// let _ = fa::Book::document_commitment;
    /// ```
    ///
    /// An ungated record would expose `Storage::Inline` bytes:
    ///
    /// ```compile_fail,E0599
    /// let _ = fa::Book::document_record;
    /// ```
    pub fn document_commitment(
        &mut self,
        oid: &fa_model::Oid,
    ) -> Result<Option<[u8; 32]>, BookError> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => core.document_commitment(&purposes, oid))
    }

    /// The genesis spec journaled on the book root (base unit, calendar,
    /// opening date, entities) under read authority (Doctrine 8).
    pub fn spec(&self, capability: &fa_policy::Capability) -> Outcome<BookSpec> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        scope.spec()
    }

    /// Materialize a storage checkpoint over the committed spine (plan §16.6).
    /// A fresh reopen starts with a lazy delta window at the compacted frontier.
    /// Authorized head reads can reload retained commit capsules. Certified
    /// reads remain intact.
    pub fn compact_storage(&mut self) -> Result<(), BookError> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.compact_storage(&purposes)))
    }

    /// Whether the current resident delta window includes commits since `since`
    /// (Doctrine 8). A fresh reopen can return `false` until retained capsules
    /// are loaded.
    pub fn has_delta_since(
        &self,
        capability: &fa_policy::Capability,
        since: CommitSeq,
    ) -> Outcome<bool> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        scope.has_delta_since(since)
    }

    /// Open reads under `capability` for `principal` (plan §14.2), through
    /// the kernel's [`fa_journal::policy::admit_reads`]: the capability is
    /// the principal's, holds `read`, its `books` caveat admits this book,
    /// and it is neither expired nor revoked at the head — before anything
    /// else is read. Historical selectors never resurrect authority: a token
    /// revoked or expired now is refused whatever `known_at` a read would
    /// select. Each [`ReadScope`] read is then judged by the scope caveats
    /// before its query is constructed; an `accounts` caveat is refused
    /// until whole-entry visibility lands, never filtered.
    pub fn read_scope(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
    ) -> Outcome<ReadScope<'_>> {
        self.read_scope_in(&self.root, principal, capability)
    }

    /// Admit `capability` for reads under the caller's [`Cx`] (`fa-zc5w`,
    /// plan §15.2, doctrine 3 & 8). Cancellation on `cx` is observed before
    /// admission and throughout every query executed through the returned
    /// [`ReadScope`].
    pub fn read_scope_in<'b>(
        &'b self,
        cx: &Cx,
        principal: VId,
        capability: &fa_policy::Capability,
    ) -> Outcome<ReadScope<'b>> {
        let purposes = PurposeContexts::narrow_runtime_root(cx);
        purposes.query().checkpoint().map_err(BookError::Context)?;
        let admitted = with_store!(&self.store, core => core.query(&purposes, |db, book| {
            Ok(fa_journal::policy::admit_reads(db, book, principal, capability)?)
        }))?;
        Ok(admitted.map(|authority| ReadScope {
            book: self,
            authority_source: self,
            authority,
            purposes,
        }))
    }

    /// Read a trial balance or effective-range activity at a bitemporal
    /// [`crate::Coordinate`] under the caller's [`Cx`] and [`fa_policy::Capability`]
    /// (`fa-zc5w`, plan §4.8 & §15.2, doctrine 3 & 8).
    ///
    /// Authorization precedes storage observation, non-trunk coordinates are
    /// refused before touching trunk, `SystemSelector::AsOfTime` resolves only
    /// against retained `TimeEvidence` ticks, and cancellation on `cx` is
    /// observed before and during the fold.
    pub fn trial_balance_at_coordinate(
        &self,
        cx: &Cx,
        capability: &fa_policy::Capability,
        coordinate: &crate::Coordinate,
    ) -> Outcome<TrialBalance> {
        let scope = match self.read_scope_in(cx, capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        scope.trial_balance_at_coordinate(coordinate)
    }

    /// Explain one leaf account's balance at a bitemporal [`crate::Coordinate`]
    /// under the caller's [`Cx`] and [`fa_policy::Capability`] (`fa-zc5w`).
    pub fn explain_balance_at_coordinate(
        &self,
        cx: &Cx,
        capability: &fa_policy::Capability,
        account: VId,
        coordinate: &crate::Coordinate,
    ) -> Outcome<BalanceExplanation> {
        let scope = match self.read_scope_in(cx, capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        scope.explain_balance_at_coordinate(account, coordinate)
    }

    /// Read one journal entry at a bitemporal [`crate::Coordinate`] under the
    /// caller's [`Cx`] and [`fa_policy::Capability`] (`fa-zc5w`).
    pub fn read_entry_at_coordinate(
        &self,
        cx: &Cx,
        capability: &fa_policy::Capability,
        vid: VId,
        coordinate: &crate::Coordinate,
    ) -> Outcome<Option<(Entry, CommitSeq)>> {
        let scope = match self.read_scope_in(cx, capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        scope.read_entry_at_coordinate(vid, coordinate)
    }

    /// Admit `capability` for current whole-book Read before accessing book data.
    fn admit_whole_book_read<'b>(
        &'b self,
        cx: &Cx,
        capability: &fa_policy::Capability,
    ) -> Outcome<ReadScope<'b>> {
        let scope = match self.read_scope_in(cx, capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if let Err(refusal) = scope.admit_whole_book(None)? {
            return Ok(Err(refusal));
        }
        Ok(Ok(scope))
    }

    /// Open a read scope over a replay using current whole-book Read authority
    /// on this source. This lets a holder-bound token issued after the fork
    /// read the replay without installing the token or any issuance record
    /// there.
    ///
    /// Admission precedes replay observation. The token must cover the
    /// complete source at HEAD, and the replay must retain the source's
    /// logical book identity. The scope borrows both books immutably, so a
    /// later source mutation requires new admission.
    pub fn read_scope_for_replay<'b>(
        &'b self,
        replay: &'b Book,
        principal: VId,
        capability: &fa_policy::Capability,
    ) -> Outcome<ReadScope<'b>> {
        self.read_scope_for_replay_in(&self.root, replay, principal, capability)
    }

    /// [`Book::read_scope_for_replay`] bound to the caller's [`Cx`] (`fa-zc5w`).
    pub fn read_scope_for_replay_in<'b>(
        &'b self,
        cx: &Cx,
        replay: &'b Book,
        principal: VId,
        capability: &fa_policy::Capability,
    ) -> Outcome<ReadScope<'b>> {
        let admitted = match self.read_scope_in(cx, principal, capability)? {
            Ok(admitted) => admitted,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if let Err(denial) = fa_policy::reach(capability, &fa_policy::Reach::whole_book(true), None)
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        let source_book = self.context().book_id;
        let replay_book =
            with_store!(&replay.store, core => core.spec(&admitted.purposes))?.book_id;
        if replay.context().book_id != source_book || replay_book != source_book {
            return Ok(Err(fa_journal::policy::refusal(
                &fa_policy::Denial::OutOfScope {
                    caveat: "books",
                    value: "a replay of a different logical book".into(),
                },
            )));
        }
        Ok(Ok(ReadScope {
            book: replay,
            authority_source: self,
            authority: admitted.authority,
            purposes: admitted.purposes,
        }))
    }

    /// Admit `capability` as current authority over this book before
    /// anything else is read (doctrine 8): its `books` caveat admits this
    /// book, and at the head it is neither expired nor revoked (a
    /// holder-bound token must also have been issued here). It requires no
    /// op and judges no scope caveat: what a command then reads or writes is
    /// admitted by that command ([`Book::read_scope`], or the kernel at the
    /// write). A host that binds a session to a capability calls this on
    /// every open, so a token expired or revoked now observes nothing.
    pub fn admit_current(&self, capability: &fa_policy::Capability) -> Outcome<()> {
        if let Err(denial) = fa_policy::scope(capability, self.context().book_id) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        let purposes = self.purposes();
        with_store!(&self.store, core => core.query(&purposes, |db, book| {
            Ok(fa_journal::policy::current_at(db, book, capability)?.map(|_| ()))
        }))
    }

    /// Preflight a source-derived write into one explicitly confined draft.
    /// This grants no report, entry or document read operation.
    pub fn admit_draft_sources(
        &self,
        capability: &fa_policy::Capability,
        name: &str,
    ) -> Outcome<()> {
        let purposes = self.purposes();
        with_store!(&self.store, core => core.query(&purposes, |db, book| {
            Ok(fa_journal::draft::admit_sources(db, book, capability, name)?.map(|_| ()))
        }))
    }

    /// Resolve only the owned open draft already named by this capability's
    /// explicit branch caveat, for a source-derived write preparation.
    pub fn draft_source_name(&self, capability: &fa_policy::Capability) -> Outcome<String> {
        let purposes = self.purposes();
        with_store!(&self.store, core => core.query(&purposes, |db, book| {
            Ok(fa_journal::draft::admit_sources_for_branch(db, book, capability)?
                .map(|admission| admission.name().to_string()))
        }))
    }

    /// Resolve only the canonical handle of one explicitly named open-item
    /// source under the owned draft's current capability. No source payload
    /// is returned; an absent or out-of-scope target yields the same `None`.
    pub fn draft_source_entry_ref(
        &mut self,
        capability: &fa_policy::Capability,
        name: &str,
        vid: fgdb_types::VId,
    ) -> Outcome<Option<fa_model::EntryRef>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => core.draft_source_entry_ref(
            &purposes, capability, name, vid,
        ))
    }

    /// Admit a confined draft's exact reversal source before a surface loads
    /// it. This checks the complete source footprint and derived effect scope,
    /// returning no source payload or general read authority.
    #[allow(clippy::too_many_arguments)]
    pub fn admit_draft_reversal_source(
        &mut self,
        capability: &fa_policy::Capability,
        name: &str,
        vid: fgdb_types::VId,
        effective_date: Option<DateDay>,
        effective_period: Option<&str>,
    ) -> Outcome<bool> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => core.admit_draft_reversal_source(
            &purposes, capability, name, vid, effective_date, effective_period,
        ))
    }

    /// Admit and read a confined draft's exact reversal source entry under the
    /// draft's current `Post` capability (Doctrine 8).
    #[allow(clippy::too_many_arguments)]
    pub fn read_draft_reversal_source(
        &mut self,
        capability: &fa_policy::Capability,
        name: &str,
        vid: fgdb_types::VId,
        effective_date: Option<DateDay>,
        effective_period: Option<&str>,
    ) -> Outcome<Option<fa_model::Entry>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => core.read_draft_reversal_source(
            &purposes, capability, name, vid, effective_date, effective_period,
        ))
    }
}

/// Reads of one book under one admitted capability (see [`Book::read_scope`]):
/// the blocking adapter over the kernel's [`fa_journal::policy::ReadAuthority`].
/// Every read resolves its recorded frontier first (`None` is the head) and
/// is refused before its query is constructed when a scope caveat does not
/// admit what it reaches; it never returns a filtered result.
pub struct ReadScope<'b> {
    book: &'b Book,
    /// Current issuance, expiry and revocation belong to this immutable
    /// source handle, including when the query target is a historical replay.
    authority_source: &'b Book,
    authority: fa_journal::policy::ReadAuthority,
    pub(crate) purposes: PurposeContexts,
}

impl fmt::Debug for ReadScope<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ReadScope({:?}, {:?})", self.book, self.authority)
    }
}

impl Book {
    /// Fold period activity strictly for an account-subtree capability at
    /// `known_at` (`None` = HEAD) without loading unrelated entry payloads
    /// (plan §14.2, FA-INV-10.whole-entry, bead fa-0x0.1).
    pub fn scoped_period_activity(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        periods: &[String],
        known_at: Option<CommitSeq>,
    ) -> Outcome<fa_registers::ScopedPeriodActivity> {
        let purposes = self.purposes();
        with_store!(&self.store, core => core.scoped_period_activity(
            &purposes, principal, capability, periods, known_at,
        ))
    }

    /// Certify period activity for an account-subtree capability, binding its
    /// exact resolved subtree, chart epoch, periods, and scope commitment
    /// (bead fa-0x0.1).
    pub fn certify_scoped_period_activity(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        periods: &[String],
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::CertifiedScopedPeriodActivity> {
        let purposes = self.purposes();
        with_store!(&self.store, core => core.certify_scoped_period_activity(
            &purposes, principal, capability, periods, known_at,
        ))
    }

    /// Verify and replay a [`crate::ScopedPeriodActivityCertificate`], refusing
    /// if the caller's reach or expected reach disagrees with the bound scope.
    pub fn replay_scoped_period_activity(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::ScopedPeriodActivityCertificate,
        expected: Option<&crate::ScopedPeriodActivityExpectation>,
    ) -> Outcome<fa_registers::ScopedPeriodActivity> {
        let purposes = self.purposes();
        with_store!(&self.store, core => core.replay_scoped_period_activity(
            &purposes, principal, capability, certificate, expected,
        ))
    }

    /// Retain a verified [`crate::ScopedPeriodActivityCertificate`] in the
    /// book's certificate store under current `Read + Produce` direct-write
    /// authority.
    pub fn retain_scoped_period_activity(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::ScopedPeriodActivityCertificate,
    ) -> Outcome<crate::RetainedCertificate> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.retain_scoped_period_activity(&purposes, principal, capability, certificate)
        ))
    }

    /// Read a retained [`crate::ScopedPeriodActivityCertificate`] by digest.
    pub fn read_scoped_period_activity(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        digest: &[u8; 32],
    ) -> Outcome<crate::ScopedPeriodActivityCertificate> {
        let purposes = self.purposes();
        with_store!(&self.store, core => core.read_scoped_period_activity(
            &purposes, principal, capability, digest,
        ))
    }
}

impl fmt::Debug for Book {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Book({:?}, calendar {})",
            self.context().book_id,
            self.context().calendar.id
        )
    }
}

mod authority_close;
mod bank_custody;
mod closing_settlement;
mod governance;
mod posting;
pub use posting::DocumentStanding;
mod read_scope;
mod registers_bundles;
mod reports_aging;
mod schema_rea;
mod source_intake;
mod sweeps_statements;
mod verify_forensics;

#[cfg(test)]
mod tests;
