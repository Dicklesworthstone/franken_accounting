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
use std::path::{Path, PathBuf};

use asupersync::fs::{OpenOptions, UnixVfs, Vfs};
use asupersync::io::AsyncWriteExt;
use asupersync::runtime::{Runtime, RuntimeBuilder};
use asupersync::{Budget, Cx};
use fa_journal::blob::DurableDirectory;
use fa_journal::rows::{AccountRow, PeriodRow};
use fa_journal::{
    AccountSpec, BookContext, BookSpec, ChartInstalled, KernelError, PostRequest, Posted, Refusal,
    Transitioned,
};
use fa_model::{Entry, Erasable, SealKey};
use fa_registers::{
    AvailabilityVerification, BalanceExplanation, Fold, OpenItem, OpenItemVerification,
    TrialBalance, Verification,
};
use fa_time::{DateDay, PeriodDef, PeriodTransition};
use fgdb::{Database, DatabaseKeys, MemVfs};
use fgdb_crypto::{CryptoCx, DeterministicEntropy, EntropyError, SystemEntropy, derive_key};
use fgdb_types::context::{CommitCx, PurposeContexts, QueryCx};
use fgdb_types::ids::DatabaseSecurityNamespaceId;
use fgdb_types::{CommitSeq, VId};

use crate::AsyncBook;
use crate::async_book::{ScratchReplayMode, rooted_path, sync_file};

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
        match self {
            Self::Kernel(KernelError::EngagementSourceChanged { .. }) => fa_journal::exit::REFUSAL,
            Self::Registers(fa_registers::RegisterError::Capacity(_)) => fa_journal::exit::REFUSAL,
            Self::Registers(fa_registers::RegisterError::InvalidSelection(_))
            | Self::Lantern(
                fa_lantern::LanternError::Unregistered { .. }
                | fa_lantern::LanternError::Parameter { .. },
            ) => fa_journal::exit::USAGE,
            Self::Lantern(
                fa_lantern::LanternError::Overflow(_)
                | fa_lantern::LanternError::Money(_)
                | fa_lantern::LanternError::BudgetExhausted { .. }
                | fa_lantern::LanternError::RoleUnassigned { .. },
            ) => fa_journal::exit::REFUSAL,
            Self::Runtime(_)
            | Self::Open(_)
            | Self::Io(..)
            | Self::KeyFile(_)
            | Self::KeyFilePermissions { .. }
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
    /// `FA-REF-155` key-file permissions, exit 4), return the structured
    /// [`Refusal`].
    #[must_use]
    pub fn refusal(&self) -> Option<Refusal> {
        match self {
            Self::Kernel(KernelError::EngagementSourceChanged {
                engagement,
                prior,
                detail,
            }) => Some(Refusal::new(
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
            )),
            Self::Registers(fa_registers::RegisterError::Capacity(diagnosis)) => {
                Some(diagnosis.refusal())
            }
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

/// Which [`PLAN_BINDINGS`] differ between two PostEntry plans.
fn post_plan_changes(was: &fa_intents::PostPlan, now: &fa_intents::PostPlan) -> [bool; 6] {
    let (a, b) = (was.certificate(), now.certificate());
    [
        a.snapshot_seq != b.snapshot_seq,
        a.security_policy_epoch != b.security_policy_epoch,
        a.period != b.period,
        (a.principal, a.capability_commitment, a.expires_at)
            != (b.principal, b.capability_commitment, b.expires_at),
        was.prepared_entry() != now.prepared_entry(),
        a.effects_digest != b.effects_digest,
    ]
}

fn named_changes(differs: [bool; 6]) -> Vec<&'static str> {
    PLAN_BINDINGS
        .into_iter()
        .zip(differs)
        .filter_map(|(name, differs)| differs.then_some(name))
        .collect()
}

/// One open book.
pub struct Book {
    runtime: Runtime,
    root: Cx,
    store: Store,
    owner_token: [u8; 32],
}

/// What an engagement's summary of uncorrected misstatements is computed
/// from (plan §11.12).
struct UncorrectedInputs {
    view: fa_journal::EngagementView,
    corrections: Vec<fa_journal::OutOfPeriodCorrection>,
    /// Original proposals from the checked ancestry, never transformed
    /// carried balance-sheet amounts or an ordinal in the wrong engagement.
    source_proposals:
        std::collections::BTreeMap<fa_journal::CarryForwardSource, fa_journal::ProposedAdjustment>,
    summary: fa_journal::UncorrectedSummary,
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

    /// The book's head: the latest recorded sequence, which a read at head
    /// observes and a write's result follows (the robot envelope's
    /// `coordinate.known_at`, plan Appendix D). Read-only.
    pub fn head(&self) -> Result<CommitSeq, BookError> {
        with_store!(&self.store, core => core.head(&self.purposes()))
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
        let before_seq = self.head().map_err(|e| e.to_string())?;
        let guard = fa_journal::op_witness::begin();
        let out = f(self)?;
        let raw = guard.finish();
        let after_seq = self.head().map_err(|e| e.to_string())?;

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

    /// Install a chart as one journaled schema effect (plan §4.3).
    pub fn install_chart(
        &mut self,
        accounts: &[AccountSpec],
        principal: VId,
        effective_date: DateDay,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<ChartInstalled> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.install_chart(
            &purposes, accounts, principal, effective_date, idempotency_key, capability,
        )))
    }

    /// Open a new account as a journaled `SchemaChange` (`kind = 2`, plan §5.6).
    #[allow(clippy::too_many_arguments)]
    pub fn open_account(
        &mut self,
        spec: &AccountSpec,
        opened: DateDay,
        closed: Option<DateDay>,
        principal: VId,
        effective_date: DateDay,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::AccountLifecycleRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.open_account(
            &purposes, spec, opened, closed, principal, effective_date, idempotency_key, capability,
        )))
    }

    /// Close an account at `closed_on` as a journaled `SchemaChange` (`kind = 3`, plan §5.6).
    #[allow(clippy::too_many_arguments)]
    pub fn close_account(
        &mut self,
        code: &str,
        closed_on: DateDay,
        principal: VId,
        effective_date: DateDay,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::AccountLifecycleRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.close_account(
            &purposes, code, closed_on, principal, effective_date, idempotency_key, capability,
        )))
    }

    /// Promote a leaf account to a summary account at `promotion_date` as a
    /// journaled `SchemaChange` (`kind = 4`, plan §5.6).
    #[allow(clippy::too_many_arguments)]
    pub fn promote_to_summary(
        &mut self,
        code: &str,
        promotion_date: DateDay,
        principal: VId,
        effective_date: DateDay,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::AccountLifecycleRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.promote_to_summary(
            &purposes, code, promotion_date, principal, effective_date, idempotency_key, capability,
        )))
    }

    /// Derive a native summary from a retained external-detail Workpaper.
    /// The real posting kernel independently verifies its review, gross effects,
    /// and unique feed/batch identity at publication.
    pub fn prepare_external_subledger(
        &mut self,
        document: fa_model::Oid,
        template: fa_model::EntryPayload,
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_model::EntryPayload> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.prepare_external_subledger(
            &purposes, document, template, capability,
        )))
    }

    /// Derive only the named external-detail summary for this capability's
    /// own open draft, under its explicit draft branch confinement.
    pub fn prepare_external_subledger_in_draft(
        &mut self,
        capability: &fa_policy::Capability,
        name: &str,
        document: fa_model::Oid,
        template: fa_model::EntryPayload,
    ) -> Outcome<fa_model::EntryPayload> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.prepare_external_subledger_in_draft(
            &purposes, capability, name, document, template,
        )))
    }

    /// Recompute one externally fed summary from its reviewed immutable detail.
    pub fn reconcile_external_subledger_feed(
        &self,
        entry: fa_model::EntryRef,
        known_at: Option<CommitSeq>,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::ExternalSubledgerReconciliation> {
        with_store!(&self.store, core => core.reconcile_external_subledger_feed(
            &self.purposes(), entry, known_at, capability,
        ))
    }

    /// Compare a reviewed external-feed manifest with every recorded delivery
    /// in its effective window under the caller's current authority.
    pub fn verify_external_feed_manifest(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        document: fa_model::Oid,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::external_subledger::VerifiedFeedManifest> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.verify_external_feed_manifest(
            &purposes, principal, capability, document, known_at,
        )))
    }

    /// Prepare a fixed-effects recurring schedule for independent approval.
    pub fn plan_recurring(
        &self,
        capability: &fa_policy::Capability,
        spec: crate::RecurringSpec,
    ) -> Outcome<crate::RecurringPlan> {
        with_store!(&self.store, core => core.plan_recurring(&self.purposes(), capability, spec))
    }

    /// Publish a recurring schedule whose complete proposal has been approved.
    pub fn create_recurring(
        &mut self,
        capability: &fa_policy::Capability,
        plan: crate::RecurringPlan,
        approvals: Vec<fa_model::ApprovalRef>,
    ) -> Outcome<crate::RecurringRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.create_recurring(
            &purposes, capability, plan, approvals,
        )))
    }

    /// Current recurring schedules, with verified journal-derived progress.
    pub fn recurring_schedules(
        &self,
        capability: &fa_policy::Capability,
    ) -> Outcome<Vec<crate::RecurringView>> {
        with_store!(&self.store, core => core.recurring_schedules(&self.purposes(), capability))
    }

    /// Verified schedule progress and its exact recorded journal prefix.
    pub fn recurring_schedules_at(
        &mut self,
        capability: &fa_policy::Capability,
        known_at: Option<CommitSeq>,
    ) -> Outcome<(CommitSeq, Vec<crate::RecurringView>)> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.recurring_schedules_at(&purposes, capability, known_at)
        ))
    }

    /// Find the exact unminted recurring effects through a normal close
    /// period at a retained recorded prefix.
    pub fn discover_recurring_close_inputs(
        &mut self,
        capability: &fa_policy::Capability,
        period: &str,
        known_at: CommitSeq,
        limit: std::num::NonZeroUsize,
    ) -> Outcome<crate::recurring::RecurringCloseInputs> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.discover_recurring_close_inputs(&purposes, capability, period, known_at, limit)
        ))
    }

    /// Rehearse the period's due recurring effects through the native posting
    /// kernel in a new memory book.
    pub fn rehearse_recurring_close(
        &mut self,
        capability: &fa_policy::Capability,
        period: &str,
        known_at: CommitSeq,
    ) -> Outcome<crate::recurring::RecurringCloseRehearsal> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.rehearse_recurring_close(&purposes, capability, period, known_at)
        ))
    }

    /// Rehearse due recurring entries, apply the named drafts in order in the
    /// same scratch book, and return the resulting native trial balance.
    pub fn rehearse_recurring_close_with_drafts(
        &mut self,
        capability: &fa_policy::Capability,
        period: &str,
        known_at: CommitSeq,
        draft_names: Vec<String>,
    ) -> Outcome<crate::recurring::RecurringDraftCloseReport> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.rehearse_recurring_close_with_drafts(&purposes, capability, period, known_at, draft_names)
        ))
    }

    /// Stop future recurring effects with a journaled cancellation.
    pub fn cancel_recurring(
        &mut self,
        capability: &fa_policy::Capability,
        name: &str,
        reason: &str,
    ) -> Outcome<crate::RecurringRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.cancel_recurring(
            &purposes, capability, name, reason,
        )))
    }

    /// Designate an AR/AP posting leaf and require party detail on every leg.
    pub fn create_native_subledger(
        &mut self,
        spec: &crate::NativeSubledgerSpec,
        principal: VId,
        effective_date: DateDay,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<crate::NativeSubledgerRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.create_native_subledger(
            &purposes, spec, principal, effective_date, idempotency_key, capability,
        )))
    }

    /// Assign or remove one account role (bead fa-kxc4) under SchemaChange
    /// authority; an account that already holds (or lacks) it writes nothing.
    pub fn record_account_role(
        &mut self,
        spec: &crate::account_role::AccountRoleSpec,
        principal: VId,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<crate::account_role::AccountRoleRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.record_account_role(
            &purposes, spec, principal, idempotency_key, capability,
        )))
    }

    /// The account roles held at `known_at` (the head when `None`), with the
    /// prefix they were read at, under current whole-book read authority.
    pub fn account_roles(
        &self,
        known_at: Option<CommitSeq>,
        capability: &fa_journal::Capability,
    ) -> Outcome<(CommitSeq, crate::account_role::AccountRoles)> {
        with_store!(&self.store, core => core.account_roles(
            &self.purposes(), known_at, capability,
        ))
    }

    /// Create one value of a registered dimension (bead fa-ficc) under
    /// SchemaChange authority; an identical retry writes nothing.
    pub fn create_dimension_value(
        &mut self,
        spec: &crate::dimension::DimensionValueSpec,
        principal: VId,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<crate::dimension::DimensionValueRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.create_dimension_value(
            &purposes, spec, principal, idempotency_key, capability,
        )))
    }

    /// Admit `capability` to change rules before anything is observed.
    pub fn admit_rule_change(
        &self,
        principal: VId,
        capability: &fa_journal::Capability,
    ) -> Outcome<()> {
        with_store!(&self.store, core => core.admit_rule_change(&self.purposes(), principal, capability))
    }

    /// Journal a Canon rule version (bead fa-c34) under `rule_change`
    /// authority; the kernel compiles the source itself.
    pub fn propose_rule_version(
        &mut self,
        source: &str,
        principal: VId,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<crate::rule::RuleVersionRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.propose_rule_version(
            &purposes, source, principal, idempotency_key, capability,
        )))
    }

    /// Plan activating a rule version from a date (bead fa-c34); nothing is
    /// written. Two independent Human approvers approve its proposal.
    pub fn plan_rule_activation(
        &self,
        capability: &fa_journal::Capability,
        ir_digest: &[u8; 32],
        effective_from: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<crate::rule::RuleActivationPlan> {
        with_store!(&self.store, core => core.plan_rule_activation(
            &self.purposes(), capability, ir_digest, effective_from, idempotency_key,
        ))
    }

    /// Commit a planned rule activation under the cited approvals.
    pub fn activate_rule_version(
        &mut self,
        capability: &fa_journal::Capability,
        plan: crate::rule::RuleActivationPlan,
        approvals: Vec<fa_model::ApprovalRef>,
    ) -> Outcome<crate::rule::RuleActivated> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.activate_rule_version(
            &purposes, capability, plan, approvals,
        )))
    }

    /// Prepare a rule-derived posting intent under whole-book read authority.
    /// Nothing is journaled. Pass the sealed intent to `plan` for the ordinary
    /// native rehearsal and review its effects before committing the plan.
    pub fn prepare_rule_entry(
        &self,
        capability: &fa_journal::Capability,
        ir_digest: &[u8; 32],
        event: VId,
        inputs: &crate::rule::Inputs,
        idempotency_key: &[u8],
    ) -> Outcome<fa_intents::PostIntent> {
        with_store!(&self.store, core => core.prepare_rule_entry(
            &self.purposes(), capability, ir_digest, event, inputs, idempotency_key,
        ))
    }

    /// Prepare a rule-backed Accrue or Defer using its immutable Adjusting
    /// family, event evidence, declared inputs and optional reversal schedule.
    /// Pass the resulting RuleDerived intent to native planning or posting.
    pub fn prepare_rule_intent(
        &self,
        capability: &fa_journal::Capability,
        kind: crate::rule::RuleIntentKind,
        ir_digest: &[u8; 32],
        event: VId,
        inputs: &crate::rule::Inputs,
        idempotency_key: &[u8],
    ) -> Outcome<fa_intents::PostIntent> {
        with_store!(&self.store, core => core.prepare_rule_intent(
            &self.purposes(), capability, kind, ir_digest, event, inputs, idempotency_key,
        ))
    }

    /// Derive only the admitted effects of one named rule and event for an
    /// owned open draft. The capability must hold Post and explicitly name
    /// that draft's branch; no general Read authority is granted.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_rule_entry_in_draft(
        &self,
        capability: &fa_journal::Capability,
        name: &str,
        ir_digest: &[u8; 32],
        event: VId,
        inputs: &crate::rule::Inputs,
        idempotency_key: Option<&[u8]>,
    ) -> Outcome<fa_intents::PostIntent> {
        with_store!(&self.store, core => core.prepare_rule_entry_in_draft(
            &self.purposes(), capability, name, ir_digest, event, inputs, idempotency_key,
        ))
    }

    /// Prepare a selected Adjusting rule for Accrue or Defer in the same
    /// confined source boundary. A missing key uses the ordinary derivation
    /// identity; only the completed, admitted RuleDerived intent is returned.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_rule_intent_in_draft(
        &self,
        capability: &fa_journal::Capability,
        name: &str,
        kind: crate::rule::RuleIntentKind,
        ir_digest: &[u8; 32],
        event: VId,
        inputs: &crate::rule::Inputs,
        idempotency_key: Option<&[u8]>,
    ) -> Outcome<fa_intents::PostIntent> {
        with_store!(&self.store, core => core.prepare_rule_intent_in_draft(
            &self.purposes(), capability, name, kind, ir_digest, event, inputs, idempotency_key,
        ))
    }

    /// Prepare the complete automatic event group using only the owned draft's
    /// explicitly confined Post source grant. Every member's effects must be
    /// admitted; event and rule catalog metadata remain private.
    pub fn prepare_rule_batch_in_draft(
        &self,
        capability: &fa_journal::Capability,
        name: &str,
        event: VId,
    ) -> Outcome<fa_intents::PostBatch> {
        with_store!(&self.store, core => core.prepare_rule_batch_in_draft(
            &self.purposes(), capability, name, event,
        ))
    }

    /// Prepare a complete group with exact inputs scoped by rule name inside
    /// the owned draft's source grant, without disclosing rule declarations.
    pub fn prepare_rule_batch_with_inputs_in_draft(
        &self,
        capability: &fa_journal::Capability,
        name: &str,
        event: VId,
        inputs: &crate::rule::RuleBatchInputs,
    ) -> Outcome<fa_intents::PostBatch> {
        with_store!(&self.store, core => core.prepare_rule_batch_with_inputs_in_draft(
            &self.purposes(), capability, name, event, inputs,
        ))
    }

    /// Prepare every active matching rule as one complete atomic batch.
    /// A required input or empty matching set refuses before publication.
    /// Native plan/post rechecks selection, authority and every derivation.
    pub fn prepare_rule_batch(
        &self,
        capability: &fa_journal::Capability,
        event: VId,
    ) -> Outcome<crate::rule::PreparedRuleBatch> {
        with_store!(&self.store, core => core.prepare_rule_batch(
            &self.purposes(), capability, event,
        ))
    }

    /// Prepare the complete active selection with exact per-rule inputs.
    /// Native planning and posting reproduce every supplied input and check
    /// that no matching rule was omitted.
    pub fn prepare_rule_batch_with_inputs(
        &self,
        capability: &fa_journal::Capability,
        event: VId,
        inputs: &crate::rule::RuleBatchInputs,
    ) -> Outcome<crate::rule::PreparedRuleBatch> {
        with_store!(&self.store, core => core.prepare_rule_batch_with_inputs(
            &self.purposes(), capability, event, inputs,
        ))
    }

    /// Derive and post a rule version's entry over a recorded event (bead
    /// fa-c34); the kernel re-runs the derivation in the commit.
    pub fn derive_rule_entry(
        &mut self,
        capability: &fa_journal::Capability,
        ir_digest: &[u8; 32],
        event: VId,
        inputs: &crate::rule::Inputs,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::Posted> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.derive_rule_entry(
            &purposes, capability, ir_digest, event, inputs, idempotency_key,
        )))
    }

    /// Derive and post a typed rule-backed Accrue or Defer. The native
    /// kernel rechecks the rule's exact effects and caller authority.
    pub fn derive_rule_intent(
        &mut self,
        capability: &fa_journal::Capability,
        kind: crate::rule::RuleIntentKind,
        ir_digest: &[u8; 32],
        event: VId,
        inputs: &crate::rule::Inputs,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::Posted> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.derive_rule_intent(
            &purposes, capability, kind, ir_digest, event, inputs, idempotency_key,
        )))
    }

    /// Every activated rule name and its bindings at `known_at`.
    pub fn rule_names(
        &self,
        known_at: Option<CommitSeq>,
        capability: &fa_journal::Capability,
    ) -> Outcome<(CommitSeq, Vec<crate::rule::RuleNameRow>)> {
        with_store!(&self.store, core => core.rule_names(
            &self.purposes(), known_at, capability,
        ))
    }

    /// Every rule version at `known_at` (the head when `None`), with the
    /// prefix read, under current whole-book read authority.
    pub fn rule_versions(
        &self,
        known_at: Option<CommitSeq>,
        capability: &fa_journal::Capability,
    ) -> Outcome<(CommitSeq, Vec<crate::rule::RuleVersionRow>)> {
        with_store!(&self.store, core => core.rule_versions(
            &self.purposes(), known_at, capability,
        ))
    }

    /// The rule version addressed by `ir_digest` at `known_at`, if any.
    pub fn rule_version(
        &self,
        ir_digest: &[u8; 32],
        known_at: Option<CommitSeq>,
        capability: &fa_journal::Capability,
    ) -> Outcome<(CommitSeq, Option<crate::rule::RuleVersionRow>)> {
        with_store!(&self.store, core => core.rule_version(
            &self.purposes(), ir_digest, known_at, capability,
        ))
    }

    /// Every registered kind's dimension value at `known_at` (the head when
    /// `None`), with the prefix read, under current whole-book read authority.
    pub fn dimension_values(
        &self,
        known_at: Option<CommitSeq>,
        capability: &fa_journal::Capability,
    ) -> Outcome<(
        CommitSeq,
        Vec<crate::dimension::DimensionValueRow>,
        crate::dimension::DimensionRequirements,
    )> {
        with_store!(&self.store, core => core.dimension_values(
            &self.purposes(), known_at, capability,
        ))
    }

    /// Close one dimension value from a date (bead fa-ficc) under
    /// SchemaChange authority; a value already closed then writes nothing.
    pub fn close_dimension_value(
        &mut self,
        spec: &crate::dimension::DimensionCloseSpec,
        principal: VId,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<crate::dimension::DimensionValueRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.close_dimension_value(
            &purposes, spec, principal, idempotency_key, capability,
        )))
    }

    /// Require, or stop requiring, a dimension on one account's legs
    /// (bead fa-ficc) under SchemaChange authority.
    pub fn record_dimension_requirement(
        &mut self,
        spec: &crate::dimension::DimensionRequirementSpec,
        principal: VId,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<crate::dimension::DimensionRequirementRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.record_dimension_requirement(
            &purposes, spec, principal, idempotency_key, capability,
        )))
    }

    /// Replace the allowed and forbidden values of one dimension on a
    /// posting account, independently of its required-dimension setting.
    pub fn record_dimension_constraint(
        &mut self,
        spec: &crate::dimension::DimensionConstraintSpec,
        principal: VId,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<crate::dimension::DimensionConstraintRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.record_dimension_constraint(
            &purposes, spec, principal, idempotency_key, capability,
        )))
    }

    /// Account-specific dimension value policies at `known_at` (the head
    /// when omitted), under current whole-book read authority.
    pub fn dimension_constraints(
        &self,
        known_at: Option<CommitSeq>,
        capability: &fa_journal::Capability,
    ) -> Outcome<(CommitSeq, Vec<crate::dimension::DimensionConstraintRow>)> {
        with_store!(&self.store, core => core.dimension_constraints(
            &self.purposes(), known_at, capability,
        ))
    }

    /// `selection` over only the legs tagged with `dimension`'s `value` or a
    /// value under it (`fa tb --dimension`), folded literally under current
    /// whole-book read authority.
    pub fn dimension_trial_balance(
        &self,
        selection: &crate::TrialBalanceSelection,
        known_at: Option<CommitSeq>,
        dimension: &str,
        value: &str,
        capability: &fa_journal::Capability,
    ) -> Outcome<crate::dimension::DimensionTrialBalance> {
        with_store!(&self.store, core => core.dimension_trial_balance(
            &self.purposes(), selection, known_at, dimension, value, capability,
        ))
    }

    /// Consolidate the book's legal entities for `period` at `known_at` (the
    /// head when `None`) under current whole-book read authority (plan §12.3).
    pub fn consolidation(
        &self,
        period: &str,
        known_at: Option<CommitSeq>,
        capability: &fa_journal::Capability,
    ) -> Outcome<crate::consolidation::Consolidation> {
        with_store!(&self.store, core => core.consolidation(
            &self.purposes(), period, known_at, capability,
        ))
    }

    /// Load an authenticated, complete native member book at an independently
    /// pinned recorded frontier for mapped multi-book consolidation.
    pub fn consolidation_source(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        period: &str,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::consolidation::native_multi_book::NativeConsolidationSource> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.consolidation_source(
            &purposes, principal, capability, period, known_at,
        )))
    }

    /// Load a foreign-functional member from retained Rate documents and
    /// native historical equity, with a verified inception or predecessor.
    pub fn consolidation_source_with_translation(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        period: &str,
        known_at: Option<CommitSeq>,
        selection: &crate::consolidation::native_multi_book::NativeCurrentRateSelection,
    ) -> Outcome<crate::consolidation::native_multi_book::NativeConsolidationSource> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.consolidation_source_with_translation(
            &purposes, principal, capability, period, known_at, selection,
        )))
    }

    /// Load one native member with explicit report pair associations and
    /// optional retained translation evidence. No caller balances are accepted.
    pub fn consolidation_source_selected(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        period: &str,
        known_at: Option<CommitSeq>,
        selection: &crate::consolidation::native_multi_book::NativeConsolidationSelection,
    ) -> Outcome<crate::consolidation::native_multi_book::NativeConsolidationSource> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.consolidation_source_selected(
            &purposes, principal, capability, period, known_at, selection,
        )))
    }

    /// Apply this group's native chart, roles and ownership graph to complete
    /// independently pinned member books. No elimination or approval is posted.
    pub fn consolidate_member_books(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        period: &str,
        known_at: Option<CommitSeq>,
        members: &[crate::consolidation::native_multi_book::NativeConsolidationMember],
    ) -> Outcome<crate::consolidation::native_multi_book::NativeMultiBookConsolidation> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.consolidate_member_books(
            &purposes, principal, capability, period, known_at, members,
        )))
    }

    /// Bind each active ownership relationship to its historical group
    /// investment account before the shared elimination and NCI computation.
    pub fn consolidate_member_books_selected(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        period: &str,
        known_at: Option<CommitSeq>,
        members: &[crate::consolidation::native_multi_book::NativeConsolidationMember],
        selection: &crate::consolidation::native_multi_book::NativeGroupSelection,
    ) -> Outcome<crate::consolidation::native_multi_book::NativeMultiBookConsolidation> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.consolidate_member_books_selected(
            &purposes, principal, capability, period, known_at, members, selection,
        )))
    }

    /// Consolidate in the historical book's shared functional currency,
    /// using independently verified retained valuations. Whole-book Read
    /// authority is required before loading complete source history.
    pub fn functional_consolidation(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        period: &str,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::consolidation::FunctionalConsolidation> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.functional_consolidation(
            &purposes, principal, capability, period, known_at,
        )))
    }

    /// Certify the exact functional group report, its Rate sources and
    /// valuation laws under current whole-book Read and Produce authority.
    pub fn certify_functional_consolidation(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        period: &str,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::CertifiedReport> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.certify_functional_consolidation(
            &purposes, principal, capability, period, known_at,
        )))
    }

    /// Certify a functional consolidation at a retained clock instant,
    /// including the TimeEvidence used to select its journal prefix.
    pub fn certify_functional_consolidation_at_instant(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        period: &str,
        requested_utc_ns: u64,
    ) -> Outcome<crate::CertifiedReport> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.certify_functional_consolidation_at_instant(
            &purposes, principal, capability, period, requested_utc_ns,
        )))
    }

    /// Read journaled native subledgers at one prefix under current authority.
    pub fn native_subledgers(
        &self,
        known_at: Option<CommitSeq>,
        capability: &fa_journal::Capability,
    ) -> Outcome<Vec<crate::NativeSubledger>> {
        with_store!(&self.store, core => core.native_subledgers(
            &self.purposes(), known_at, capability,
        ))
    }

    /// Compare the exact party detail with the independent control-leaf fold.
    pub fn reconcile_native_subledger(
        &self,
        code: &str,
        effective_through: DateDay,
        known_at: Option<CommitSeq>,
        capability: &fa_journal::Capability,
    ) -> Outcome<crate::NativeSubledgerReconciliation> {
        with_store!(&self.store, core => core.reconcile_native_subledger(
            &self.purposes(), code, effective_through, known_at, capability,
        ))
    }

    /// Certify the complete native party detail and independent control fold.
    pub fn certify_native_subledger(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::NativeSubledgerRequest,
    ) -> Outcome<crate::CertifiedNativeSubledger> {
        with_store!(&self.store, core => core.certify_native_subledger(
            &self.purposes(), principal, capability, request,
        ))
    }

    /// Replay an original certificate against independently retained scope.
    pub fn replay_native_subledger(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::NativeSubledgerCertificate,
        expected: &crate::NativeSubledgerRequest,
    ) -> Outcome<crate::NativeSubledgerReconciliation> {
        with_store!(&self.store, core => core.replay_native_subledger(
            &self.purposes(), principal, capability, certificate, expected,
        ))
    }

    /// Attribute a native reconciliation's later changes to journal entries.
    pub fn native_subledger_certificate_status(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::NativeSubledgerCertificate,
    ) -> Outcome<crate::CertificateStatus> {
        with_store!(&self.store, core => core.native_subledger_certificate_status(
            &self.purposes(), principal, capability, certificate,
        ))
    }

    /// Journal and materialize a `Party` vertex (`SchemaChange` `kind = 5`, plan §4.5, bead `fa-l2h`).
    #[allow(clippy::too_many_arguments)]
    pub fn create_party(
        &mut self,
        spec: &fa_model::PartySpec,
        principal: VId,
        effective_date: DateDay,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::ReaControlRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.create_party(
            &purposes, spec, principal, effective_date, idempotency_key, capability,
        )))
    }

    /// Journal and materialize an `Instrument` vertex (`SchemaChange` `kind = 6`, plan §4.5, bead `fa-l2h`).
    #[allow(clippy::too_many_arguments)]
    pub fn create_instrument(
        &mut self,
        spec: &fa_model::InstrumentSpec,
        principal: VId,
        effective_date: DateDay,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::ReaControlRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.create_instrument(
            &purposes, spec, principal, effective_date, idempotency_key, capability,
        )))
    }

    /// Journal and materialize a `LegalEntity` vertex (plan §4.1, §4.5).
    pub fn create_legal_entity(
        &mut self,
        spec: &fa_model::LegalEntityFullSpec,
        principal: VId,
        effective_date: DateDay,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::ReaControlRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.create_legal_entity(
            &purposes, spec, principal, effective_date, idempotency_key, capability,
        )))
    }

    /// Journal an immutable reviewed acquisition-date consolidation allocation
    /// (plan §12.3, bead `fa-consolidation-acquisition-allocation-7jbc`).
    pub fn record_acquisition_allocation(
        &mut self,
        spec: &fa_journal::AcquisitionAllocationSpec,
        principal: VId,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::AcquisitionAllocationRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.record_acquisition_allocation(
            &purposes, spec, principal, idempotency_key, capability,
        )))
    }

    /// Read admitted acquisition-date consolidation allocations at `known_at`
    /// (or HEAD), enforcing whole-book read authority first (Doctrine #8).
    pub fn acquisition_allocations_at(
        &self,
        known_at: Option<CommitSeq>,
        capability: &fa_journal::Capability,
    ) -> Outcome<Vec<fa_journal::AcquisitionAllocationControl>> {
        let purposes = self.purposes();
        with_store!(&self.store, core => core.acquisition_allocations_at(
            &purposes, known_at, capability,
        ))
    }

    /// Journal an `ExternalId` bound to an existing party, legal entity or
    /// instrument (plan §4.5).
    pub fn bind_external_id(
        &mut self,
        binding: &fa_model::ExternalIdBinding,
        principal: VId,
        effective_date: DateDay,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::ReaControlRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.bind_external_id(
            &purposes, binding, principal, effective_date, idempotency_key, capability,
        )))
    }

    /// Journal a party's replacement identifier set (plan §4.5).
    pub fn update_party_identifiers(
        &mut self,
        update: &fa_model::PartyIdentifierUpdate,
        principal: VId,
        effective_date: DateDay,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::ReaControlRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.update_party_identifiers(
            &purposes, update, principal, effective_date, idempotency_key, capability,
        )))
    }

    /// Journal a valid-time relationship edge between two parties or legal
    /// entities (plan §4.5).
    pub fn record_relationship(
        &mut self,
        spec: &fa_model::RelationshipSpec,
        principal: VId,
        effective_date: DateDay,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::ReaControlRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.record_relationship(
            &purposes, spec, principal, effective_date, idempotency_key, capability,
        )))
    }

    /// Journal a deposit's Part 370 participant profile (`SchemaChange`
    /// `kind = 23`, plan §15.6 workflow 3, bead `fa-p370`).
    pub fn record_deposit_profile(
        &mut self,
        spec: &fa_model::DepositProfileSpec,
        principal: VId,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::ReaControlRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.record_deposit_profile(
            &purposes, spec, principal, idempotency_key, capability,
        )))
    }

    /// Journal and materialize an REA economic `Event` vertex (`SchemaChange` `kind = 11`,
    /// plan §4.1 `Event`, §4.5, FA-INV-05, bead `fa-f3bo`).
    #[allow(clippy::too_many_arguments)]
    pub fn record_event(
        &mut self,
        spec: &fa_model::EventSpec,
        principal: VId,
        effective_date: DateDay,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::ReaControlRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.record_event(
            &purposes, spec, principal, effective_date, idempotency_key, capability,
        )))
    }

    /// Rebuild and verify the book's REA graph snapshot at `known_at` (`None` = head).
    pub fn rea_snapshot(
        &self,
        known_at: Option<CommitSeq>,
    ) -> Result<fa_journal::ReaSnapshot, BookError> {
        with_store!(&self.store, core => core.rea_snapshot(&self.purposes(), known_at))
    }

    /// List committed REA economic events at `known_at` (`None` = head), ordered by `(occurred_on, code)`.
    pub fn events(
        &self,
        capability: &fa_policy::Capability,
        known_at: Option<CommitSeq>,
    ) -> Outcome<Vec<fa_journal::EventRow>> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let seq = match scope.admit_whole_book(known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.events(&scope.purposes, Some(seq)))?,
        ))
    }

    /// Read a committed REA economic event by `vid` at `known_at` (`None` = head).
    pub fn read_event(
        &self,
        vid: VId,
        known_at: Option<CommitSeq>,
    ) -> Result<Option<fa_journal::EventRow>, BookError> {
        with_store!(&self.store, core => core.read_event(&self.purposes(), vid, known_at))
    }

    /// Journal one fiscal year's period births under schema-change authority.
    pub fn create_periods(
        &mut self,
        fiscal_year: i32,
        principal: VId,
        capability: &fa_journal::Capability,
    ) -> Outcome<(CommitSeq, Vec<PeriodDef>)> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.create_periods(&purposes, fiscal_year, principal, capability)))
    }

    /// Move a period along the state machine under `capability` (plan §14:
    /// it must be `principal`'s and hold the transition's op). The period
    /// dates the control entry (`fa_journal::period::transition_date`); no
    /// caller supplies a date. The facade
    /// seals the description with fresh salt, so it cites no approvals:
    /// transitions that need approvers (Lock, SoftClosed→Reopen) are planned
    /// with [`Book::plan_transition`], approved with [`Book::approve`], and
    /// committed with [`Book::transition_planned`].
    #[allow(clippy::too_many_arguments)]
    pub fn transition_period(
        &mut self,
        period_code: &str,
        t: PeriodTransition,
        principal: VId,
        reason_code: u16,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<Transitioned> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.transition_period(
            &purposes, period_code, t, principal, reason_code, idempotency_key, capability,
        )))
    }

    /// The requested period's current version under direct transition authority.
    /// A caller can bind its generated idempotency key to this version without
    /// reading the rest of the fiscal calendar.
    pub fn period_transition_version(
        &self,
        period_code: &str,
        transition: PeriodTransition,
        principal: VId,
        capability: &fa_journal::Capability,
        plan_only: bool,
    ) -> Outcome<Option<CommitSeq>> {
        let purposes = self.purposes();
        with_store!(&self.store, core => core.query(&purposes, |db, book| {
            Ok(fa_journal::period::period_transition_version(
                db, &purposes, book, period_code, transition, principal, capability, plan_only,
            )?)
        }))
    }

    /// Plan a transition without committing: the book authenticates the
    /// sealed proposal, period basis and policy epoch. Approvers bind its
    /// `proposal_digest`; [`Book::transition_planned`] commits that same
    /// transition under independently checked current authority.
    /// An Open from this read-only method is proposal-only. Use
    /// [`Book::plan_open_transition`] to rehearse the scheduled monetary
    /// effects required before an opening can be published.
    #[allow(clippy::too_many_arguments)]
    pub fn plan_transition(
        &self,
        period_code: &str,
        t: PeriodTransition,
        principal: VId,
        reason_code: u16,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::TransitionPlan> {
        with_store!(&self.store, core => core.plan_transition(
            &self.purposes(), period_code, t, principal, reason_code, idempotency_key,
        ))
    }

    /// The digest an approval of `plan` binds; refuses an unsigned, changed
    /// or foreign plan and a book that no longer reproduces its proposal.
    pub fn plan_digest(&self, plan: &fa_journal::TransitionPlan) -> Outcome<[u8; 32]> {
        with_store!(&self.store, core => core.plan_digest(plan))
    }

    /// Rehearse a period opening and authenticate its exact scheduled
    /// reversals and blocked outcomes. No transaction is published. The
    /// current capability must authorize the opening and its monetary effects;
    /// a later change to those effects invalidates the plan before publication.
    pub fn plan_open_transition(
        &mut self,
        period_code: &str,
        principal: VId,
        reason_code: u16,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::TransitionPlan> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.plan_open_transition(
            &purposes, period_code, principal, reason_code, idempotency_key, capability,
        )))
    }

    /// Commit the authenticated planned transition under `capability`,
    /// citing `approvals` of its proposal digest. A changed transition,
    /// period or policy refuses with PlanInvalidated even when no approval
    /// is required. Exact recorded retries retain their original outcome;
    /// current authority is required on every call.
    pub fn transition_planned(
        &mut self,
        plan: &fa_journal::TransitionPlan,
        t: PeriodTransition,
        capability: &fa_journal::Capability,
        approvals: &[fa_model::ApprovalRef],
    ) -> Outcome<Transitioned> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.transition_planned(
            &purposes, plan, t, capability, approvals,
        )))
    }

    /// Record an approval of `proposal_digest` under `capability` (plan
    /// §14.3): a journaled object bound to the digest and the current
    /// security policy epoch. The capability must hold `approve`.
    pub fn approve(
        &mut self,
        capability: fa_journal::Capability,
        proposal_digest: [u8; 32],
    ) -> Outcome<fa_journal::Approved> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.approve(&purposes, capability, proposal_digest)))
    }

    /// Prepare the public approval body and registered key coordinates
    /// without publishing ([`AsyncBook::prepare_approval_signature`]).
    pub fn prepare_approval_signature(
        &self,
        capability: &fa_journal::Capability,
        proposal_digest: [u8; 32],
    ) -> Outcome<ApprovalSigningRequest> {
        let purposes = self.purposes();
        with_store!(&self.store, core => core.prepare_approval_signature(
            &purposes, capability, proposal_digest,
        ))
    }

    /// Prepare a public signing transcript for a fully admitted entry
    /// ([`AsyncBook::prepare_entry_approval_signature`]).
    pub fn prepare_entry_approval_signature(
        &self,
        capability: &fa_journal::Capability,
        proposal: &fa_model::EntryPayload,
    ) -> Outcome<ApprovalSigningRequest> {
        let purposes = self.purposes();
        with_store!(&self.store, core => core.prepare_entry_approval_signature(
            &purposes, capability, proposal,
        ))
    }

    /// Publish the reviewed entry's approval with the client's signature
    /// ([`AsyncBook::approve_entry_detached`]).
    pub fn approve_entry_detached(
        &mut self,
        capability: fa_journal::Capability,
        proposal: &fa_model::EntryPayload,
        signature: fa_policy::PrincipalSignature,
    ) -> Outcome<fa_journal::Approved> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.approve_entry_detached(
            &purposes, capability, proposal, signature,
        )))
    }

    /// Record an externally signed approval under current authority
    /// ([`AsyncBook::approve_detached`]). Only the public signature crosses
    /// this boundary; the handle never receives or retains the client's key.
    pub fn approve_detached(
        &mut self,
        capability: fa_journal::Capability,
        proposal_digest: [u8; 32],
        signature: fa_policy::PrincipalSignature,
    ) -> Outcome<fa_journal::Approved> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.approve_detached(
            &purposes, capability, proposal_digest, signature,
        )))
    }

    /// [`Self::approve`] signed with the principal's key (plan §14.5,
    /// fa-kae; [`AsyncBook::approve_signed`]).
    pub fn approve_signed(
        &mut self,
        capability: fa_journal::Capability,
        proposal_digest: [u8; 32],
        key: &fa_notary::SigningKey,
    ) -> Outcome<fa_journal::Approved> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.approve_signed(&purposes, capability, proposal_digest, key)))
    }

    /// Record an Appendix A scoped approval binding `proposal_digest` with
    /// optional `effects_digest` and/or `target_coordinate`
    /// ([`AsyncBook::approve_scoped`]).
    pub fn approve_scoped(
        &mut self,
        capability: fa_journal::Capability,
        proposal_digest: [u8; 32],
        effects_digest: Option<[u8; 32]>,
        target_coordinate: Option<fa_model::Id128>,
    ) -> Outcome<fa_journal::Approved> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.approve_scoped(&purposes, capability, proposal_digest, effects_digest, target_coordinate)))
    }

    /// [`Self::approve_scoped`] signed with the principal's key
    /// ([`AsyncBook::approve_scoped_signed`]).
    pub fn approve_scoped_signed(
        &mut self,
        capability: fa_journal::Capability,
        proposal_digest: [u8; 32],
        effects_digest: Option<[u8; 32]>,
        target_coordinate: Option<fa_model::Id128>,
        key: &fa_notary::SigningKey,
    ) -> Outcome<fa_journal::Approved> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.approve_scoped_signed(&purposes, capability, proposal_digest, effects_digest, target_coordinate, key)))
    }

    /// Admit an exact entry approval without publishing or reading its
    /// signing key ([`AsyncBook::admit_entry_approval`]).
    pub fn admit_entry_approval(
        &self,
        capability: &fa_journal::Capability,
        proposal: &fa_model::EntryPayload,
    ) -> Outcome<()> {
        let purposes = self.purposes();
        with_store!(&self.store, core => core.admit_entry_approval(&purposes, capability, proposal))
    }

    /// Approve an exact entry payload, deriving its digest and admitting
    /// its complete scope together. Issued capabilities can restrict an
    /// ordinary Original/Adjusting entry by class, account subtree, period,
    /// effective date and per-leg amount. Configured principal signing
    /// applies as it does to [`Self::approve`].
    pub fn approve_entry(
        &mut self,
        capability: fa_journal::Capability,
        proposal: &fa_model::EntryPayload,
    ) -> Outcome<fa_journal::Approved> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.approve_entry(&purposes, capability, proposal)))
    }

    /// [`Self::approve_entry`] signed with the principal's registered key.
    pub fn approve_entry_signed(
        &mut self,
        capability: fa_journal::Capability,
        proposal: &fa_model::EntryPayload,
        key: &fa_notary::SigningKey,
    ) -> Outcome<fa_journal::Approved> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.approve_entry_signed(&purposes, capability, proposal, key)))
    }

    /// Sign every approval and attestation this handle records with `key`,
    /// the client's principal key ([`AsyncBook::sign_with_principal_key`]).
    pub fn sign_with_principal_key(&mut self, key: fa_notary::SigningKey) {
        with_store!(&mut self.store, core => core.sign_with_principal_key(key))
    }

    /// Register `key` as the next generation of the capability holder's
    /// signing-key chain, endorsed by its current key when it has one
    /// ([`AsyncBook::register_principal_key`]).
    #[allow(clippy::too_many_arguments)]
    pub fn register_principal_key(
        &mut self,
        capability: fa_journal::Capability,
        key: &fa_notary::SigningKey,
        endorse: Option<&fa_notary::SigningKey>,
        effective_date: DateDay,
        idempotency_key: &[u8],
        description: &str,
    ) -> Outcome<fa_journal::KeyRegistered> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.register_principal_key(
            &purposes, capability, key, endorse, effective_date, idempotency_key, description,
        )))
    }

    /// Retire the current signing key of the capability holder.
    pub fn retire_principal_key(
        &mut self,
        capability: fa_journal::Capability,
        key: &fa_notary::SigningKey,
        effective_date: DateDay,
        idempotency_key: &[u8],
        description: &str,
    ) -> Outcome<fa_journal::principal_key::KeyControlRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.retire_principal_key(
            &purposes, capability, key, effective_date, idempotency_key, description,
        )))
    }

    /// Publish a retirement already signed by the capability holder's key.
    pub fn retire_principal_key_detached(
        &mut self,
        capability: fa_journal::Capability,
        retirement: fa_policy::principal_key::PrincipalKeyRetirement,
        effective_date: DateDay,
        idempotency_key: &[u8],
        description: &str,
    ) -> Outcome<fa_journal::principal_key::KeyControlRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.retire_principal_key_detached(
            &purposes, capability, retirement, effective_date, idempotency_key, description,
        )))
    }

    /// `principal`'s signing-key chain as the journal records it.
    /// Admits whole-book `Read` or `principal`'s own current `Approve`
    /// (`PolicyControl`) authority for key registration.
    pub fn principal_keys(
        &self,
        capability: &fa_policy::Capability,
        principal: VId,
    ) -> Outcome<Vec<fa_journal::KeyGeneration>> {
        let purposes = self.purposes();
        with_store!(&self.store, core => core.principal_keys(&purposes, capability, principal))
    }

    /// Revoke a capability by its commitment under `capability` (plan §14.2):
    /// one `PolicyControl` entry carrying `ControlPayload::CapabilityEvent { Revoke }`.
    /// The capability must hold `issue_capability`.
    pub fn revoke_capability(
        &mut self,
        capability: fa_journal::Capability,
        revoked_commitment: [u8; 32],
        effective_date: DateDay,
        idempotency_key: &[u8],
        description: &str,
    ) -> Outcome<fa_journal::Revoked> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.revoke_capability(
            &purposes, capability, revoked_commitment, effective_date, idempotency_key, description,
        )))
    }

    /// Issue a holder-bound capability under `capability` (plan §14.2,
    /// fa-v62). The capability must hold `issue_capability`, and the issued
    /// one may not widen it.
    pub fn issue_capability(
        &mut self,
        capability: fa_journal::Capability,
        issued: fa_journal::Capability,
        effective_date: DateDay,
        idempotency_key: &[u8],
        description: &str,
    ) -> Outcome<fa_journal::Issued> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.issue_capability(
            &purposes, capability, issued, effective_date, idempotency_key, description,
        )))
    }

    /// Every capability this book issued, with its revocation state.
    pub fn issued_capabilities(&self) -> Result<Vec<fa_journal::IssuedCapability>, BookError> {
        with_store!(&self.store, core => core.issued_capabilities(&self.purposes()))
    }

    /// The capability issued at `commitment`, from the journal.
    pub fn issued_capability(
        &self,
        commitment: &[u8; 32],
    ) -> Result<Option<fa_journal::IssuedCapability>, BookError> {
        with_store!(&self.store, core => core.issued_capability(&self.purposes(), commitment))
    }

    pub(crate) fn start_reviewed_close_run(
        &mut self,
        capability: fa_journal::Capability,
        name: &str,
        period: &str,
        tasks: Vec<crate::ReviewedCloseTask>,
        description: &str,
    ) -> Outcome<fa_journal::close_run::CloseRunView> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.start_close_run(
            &purposes, capability, name, period, tasks, description,
        )))
    }

    /// Validate a close declaration and its pending reviews before those
    /// reviews are retained. Opening the run still requires retained reviews.
    pub fn preflight_close_run(
        &mut self,
        capability: &fa_journal::Capability,
        name: &str,
        period: &str,
        tasks: Vec<crate::ReviewedCloseTask>,
        description: &str,
        reviews: &[crate::DraftDiffCertificate],
    ) -> Outcome<()> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.preflight_close_run(
            &purposes, capability, name, period, tasks, description, reviews,
        )))
    }

    /// Journal an immutable close graph. Applications selecting retained
    /// review certificates should use [`Book::start_close_run`].
    pub fn create_close_run(
        &mut self,
        definition: &fa_journal::close_run::CloseRunDefinition,
        capability: &fa_journal::Capability,
        description: &str,
    ) -> Outcome<fa_journal::close_run::CloseRunView> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.create_close_run(
            &purposes, definition, capability, description,
        )))
    }

    /// Durable task state and dependency readiness under current authority.
    pub fn close_run_status(
        &mut self,
        name: &str,
        capability: &fa_journal::Capability,
    ) -> Outcome<Option<fa_journal::close_run::CloseRunView>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.close_run_status(&purposes, name, capability)))
    }

    pub(crate) fn admit_close_run_bank_sources(
        &self,
        name: &str,
        task: Option<&str>,
        known_at: Option<CommitSeq>,
        capability: &fa_journal::Capability,
    ) -> Outcome<()> {
        with_store!(&self.store, core => core.admit_close_run_bank_sources(
            &self.purposes(), name, task, known_at, capability,
        ))
    }

    pub(crate) fn verify_close_run_checkpoints(
        &mut self,
        name: &str,
        capability: &fa_journal::Capability,
        replay_at: Option<CommitSeq>,
    ) -> Outcome<()> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.verify_close_run_checkpoints(&purposes, name, capability, replay_at)))
    }

    /// Authenticate an issued statement, fully replay its retained report and
    /// require its accounting source to remain unchanged at the selected prefix.
    /// This check records neither a new issuance nor a close completion.
    pub fn verify_statement_issuance_checkpoint(
        &mut self,
        period: &str,
        ordinal: u32,
        known_at: Option<CommitSeq>,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::close_run::StatementIssuanceCheckpoint> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
        core.verify_statement_issuance_checkpoint(
            &purposes, period, ordinal, known_at, capability,
        )))
    }

    pub(crate) fn replay_statement_issuance_checkpoint(
        &mut self,
        period: &str,
        ordinal: u32,
        known_at: Option<CommitSeq>,
        capability: &fa_journal::Capability,
    ) -> Outcome<crate::CompletedCloseStatement> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.replay_statement_issuance_checkpoint(&purposes, period, ordinal, known_at, capability)
        ))
    }

    pub(crate) fn statement_issuance_basis_at(
        &mut self,
        period: &str,
        ordinal: u32,
        at: CommitSeq,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::close_run::StatementIssuanceCheckpoint> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.statement_issuance_basis_at(&purposes, period, ordinal, at, capability)))
    }

    /// Verify a statement's current or historical reconciliation for a close
    /// period under current whole-book Read and Reconcile authority. This
    /// exposes the immutable basis without recording a task or attestation.
    pub fn verify_bank_reconciliation_checkpoint(
        &mut self,
        manifest_oid: fa_model::Oid,
        period: &str,
        known_at: Option<CommitSeq>,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::close_run::BankReconciliationCheckpoint> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
        core.verify_bank_reconciliation_checkpoint(
            &purposes, manifest_oid, period, known_at, capability,
        )))
    }

    /// Verify complete coverage of all registered bank instruments using the
    /// explicitly selected native reconciliation manifests. An empty list
    /// succeeds only for an authenticated empty BankAccount inventory.
    pub fn verify_bank_instrument_coverage_checkpoint(
        &mut self,
        manifest_oids: &[fa_model::Oid],
        period: &str,
        known_at: Option<CommitSeq>,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::close_run::BankInstrumentCoverageCheckpoint> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
        core.verify_bank_instrument_coverage_checkpoint(
            &purposes, manifest_oids, period, known_at, capability,
        )))
    }

    /// Discover the exact retained manifest set for a period close. Every
    /// registered bank must have one unambiguous reconciliation at the cutoff.
    pub fn discover_bank_instrument_coverage(
        &mut self,
        period: &str,
        known_at: Option<CommitSeq>,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::close_run::BankInstrumentCoverageCheckpoint> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.discover_bank_instrument_coverage(&purposes, period, known_at, capability)
        ))
    }

    /// Prepare the exact period-transition proposal for a ready close task.
    #[allow(clippy::too_many_arguments)]
    pub fn plan_close_task_transition(
        &mut self,
        name: &str,
        task: &str,
        capability: &fa_journal::Capability,
        reason_code: u16,
        key: &[u8],
        description: &str,
    ) -> Outcome<fa_journal::TransitionPlan> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.plan_close_task_transition(
            &purposes, name, task, capability, reason_code, key, description,
        )))
    }

    /// Publish one ready task with its durable completion in the same commit.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_close_task(
        &mut self,
        name: &str,
        task: &str,
        capability: fa_journal::Capability,
        description: &str,
        transition_plan: Option<fa_journal::TransitionPlan>,
        approvals: Vec<fa_model::ApprovalRef>,
    ) -> Outcome<fa_journal::close_run::CloseTaskRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.execute_close_task(
            &purposes, name, task, capability, description, transition_plan, approvals,
        )))
    }

    /// Publish the selected close task only if its retained combined rehearsal
    /// still matches the durable run state and current task selection.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn execute_close_task_with_review(
        &mut self,
        name: &str,
        task: &str,
        capability: fa_journal::Capability,
        description: &str,
        transition_plan: Option<fa_journal::TransitionPlan>,
        approvals: Vec<fa_model::ApprovalRef>,
        review: Option<fa_journal::close_run::CloseTaskReview>,
    ) -> Outcome<fa_journal::close_run::CloseTaskRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.execute_close_task_with_review(
            &purposes, name, task, capability, description, transition_plan, approvals, review,
        )))
    }

    /// Open the draft `name` owned by the capability's holder (plan §15.2,
    /// fa-s7x). An Agent works on its draft; trunk changes only when a
    /// Human holding `approve` promotes it.
    pub fn open_draft(
        &mut self,
        capability: fa_journal::Capability,
        name: &str,
        effective_date: DateDay,
        description: &str,
    ) -> Outcome<fa_journal::DraftRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.open_draft(
            &purposes, capability, name, effective_date, description,
        )))
    }

    /// Rehearse `intent` through the posting pipeline and journal it into
    /// the open draft `name`; a refused intent never enters the draft.
    pub fn plan_into_draft(
        &mut self,
        capability: fa_journal::Capability,
        name: &str,
        intent: fa_journal::PostIntent,
    ) -> Outcome<fa_journal::DraftPlanned> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.plan_into_draft(
            &purposes, capability, name, intent,
        )))
    }

    /// Stage an allocation whose source balance must remain as reviewed.
    pub fn plan_balance_allocation_into_draft(
        &mut self,
        capability: fa_journal::Capability,
        name: &str,
        intent: fa_journal::PostIntent,
        source: fa_journal::allocation::BalanceSource,
    ) -> Outcome<fa_journal::DraftPlanned> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.plan_balance_allocation_into_draft(
            &purposes, capability, name, intent, source,
        )))
    }

    /// Append an ordered PostBatch to a draft atomically, without posting its
    /// members to trunk. Current authority and every posting law still apply.
    pub fn plan_batch_into_draft(
        &mut self,
        capability: fa_journal::Capability,
        name: &str,
        batch: fa_journal::PostBatch,
    ) -> Outcome<fa_journal::DraftPlanned> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.plan_batch_into_draft(
            &purposes, capability, name, batch,
        )))
    }

    /// Stage the posting members of a reviewed FX inventory at its current
    /// scope, or return the retained receipt for an exact retry.
    pub fn plan_fx_close_batch_into_draft(
        &mut self,
        capability: fa_journal::Capability,
        name: &str,
        batch: fa_journal::PostBatch,
        selected: &[crate::PreparedFxRevaluation],
    ) -> Outcome<fa_journal::DraftPlanned> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.plan_fx_close_batch_into_draft(
            &purposes, capability, name, batch, selected,
        )))
    }

    /// Rehearse and retain an atomic correction pair in an empty draft.
    /// An independent promoter publishes both reviewed entries together.
    pub fn plan_correction_into_draft(
        &mut self,
        capability: fa_journal::Capability,
        name: &str,
        reversal: fa_journal::PostIntent,
        replacement: fa_journal::PostIntent,
    ) -> Outcome<fa_journal::DraftPlanned> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.plan_correction_into_draft(
            &purposes, capability, name, reversal, replacement,
        )))
    }

    /// Rehearse this owner's retained draft members without publishing them.
    /// Returns their resolved entries, or `None` for an empty open draft.
    pub fn preview_draft(
        &mut self,
        capability: &fa_journal::Capability,
        name: &str,
    ) -> Outcome<Option<fa_journal::DraftPreview>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.preview_draft(
            &purposes, capability, name,
        )))
    }

    /// Original resolved draft entries for dependent request construction.
    /// Retained targets remain readable by the owner after discard or drift;
    /// preparing a new append still revalidates the complete draft.
    pub fn draft_entries(
        &mut self,
        capability: &fa_journal::Capability,
        name: &str,
    ) -> Outcome<Vec<fa_model::Entry>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.draft_entries(
            &purposes, capability, name,
        )))
    }

    /// Promote the draft `name`: its intents post to trunk as one batch,
    /// each admitted again under current policy.
    pub fn promote_draft(
        &mut self,
        capability: fa_journal::Capability,
        name: &str,
        effective_date: DateDay,
        description: &str,
    ) -> Outcome<fa_journal::DraftPromoted> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.promote_draft(
            &purposes, capability, name, effective_date, description,
        )))
    }

    /// Promote only the exact source reviewed by draft diff or bank match.
    /// A matching retry returns the original receipt even after later commits.
    pub fn promote_reviewed_draft(
        &mut self,
        capability: fa_journal::Capability,
        name: &str,
        effective_date: DateDay,
        description: &str,
        expected_source: [u8; 32],
    ) -> Outcome<fa_journal::DraftPromoted> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.promote_reviewed_draft(
            &purposes, capability, name, effective_date, description, expected_source,
        )))
    }

    /// Discard the open draft `name`; nothing is deleted.
    pub fn discard_draft(
        &mut self,
        capability: fa_journal::Capability,
        name: &str,
        effective_date: DateDay,
        description: &str,
    ) -> Outcome<fa_journal::DraftRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.discard_draft(
            &purposes, capability, name, effective_date, description,
        )))
    }

    /// Pre-observation base admission for `promote_draft` (`FA-INV-10`,
    /// `fa-0hs4.24`).
    pub fn admit_draft_promote(
        &self,
        capability: &fa_journal::Capability,
        name: &str,
    ) -> Outcome<()> {
        with_store!(&self.store, core => core.admit_draft_promote(&self.purposes(), capability, name))
    }

    /// Admit and read the draft `name` (`FA-INV-10`, `fa-0hs4.24`).
    pub fn draft_admitted(
        &self,
        capability: &fa_journal::Capability,
        name: &str,
    ) -> Outcome<Option<fa_journal::DraftView>> {
        with_store!(&self.store, core => core.draft_admitted(&self.purposes(), capability, name))
    }

    /// Admit and list drafts visible to `capability` (`FA-INV-10`, `fa-0hs4.24`).
    pub fn drafts_admitted(
        &self,
        capability: &fa_journal::Capability,
    ) -> Outcome<Vec<fa_journal::DraftView>> {
        with_store!(&self.store, core => core.drafts_admitted(&self.purposes(), capability))
    }

    /// The draft `name` as its records state it.
    pub fn draft(&self, name: &str) -> Result<Option<fa_journal::DraftView>, BookError> {
        with_store!(&self.store, core => core.draft(&self.purposes(), name))
    }

    /// Every draft of the book.
    pub fn drafts(&self) -> Result<Vec<fa_journal::DraftView>, BookError> {
        with_store!(&self.store, core => core.drafts(&self.purposes()))
    }

    /// Admit `capability` for statement issuance (`IssuanceControl::Issue`)
    /// before observing control dates, ticks, or period state (doctrine 8).
    pub fn admit_statement_issuance(&self, capability: &fa_journal::Capability) -> Outcome<()> {
        with_store!(&self.store, core => core.admit_statement_issuance(&self.purposes(), capability))
    }

    /// Plan the issuance of the retained statement certificate `certificate`
    /// for `period` to `issued_to` (plan §12.5, Appendix B
    /// `IssueStatements`, bead fa-wrrw): `close` and `read` are admitted
    /// first; the certificate must be a trunk statement certificate of this
    /// book reporting `period` (omit it when the certificate reports one).
    /// Nothing is written; an approver who is not the planner approves the
    /// plan's proposal digest, and [`Self::issue_statements`] commits it.
    #[allow(clippy::too_many_arguments)]
    pub fn plan_statement_issuance(
        &self,
        capability: &fa_journal::Capability,
        certificate: &[u8; 32],
        period: Option<&str>,
        issued_to: fa_journal::IssuedTo,
        document: Option<fa_model::Oid>,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::IssuancePlan> {
        let purposes = self.purposes();
        with_store!(&self.store, core => self.runtime.block_on(core.plan_statement_issuance(
            &purposes, capability, certificate, period, issued_to, document, effective_date,
            idempotency_key,
        )))
    }

    /// Journal a planned statement issuance under `capability` and the cited
    /// `approvals` (plan §12.5, bead fa-wrrw). The period's first issuance is
    /// what `AS ORIGINALLY REPORTED` reads from then on.
    pub fn issue_statements(
        &mut self,
        capability: &fa_journal::Capability,
        plan: fa_journal::IssuancePlan,
        approvals: Vec<fa_model::ApprovalRef>,
    ) -> Outcome<fa_journal::StatementsIssued> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.issue_statements(
            &purposes, capability, plan, approvals,
        )))
    }

    /// Where `AS ISSUED TO <audience>` pins `period`'s reads (plan §7.4): the
    /// period's first issuance to `audience` (FA-REF-173 when there is none).
    pub fn issued_to(
        &self,
        capability: &fa_policy::Capability,
        period: &str,
        audience: fa_journal::IssuedTo,
    ) -> Outcome<fa_journal::IssuanceRecord> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if let Err(refusal) = scope.admit_periods(&[period], None)? {
            return Ok(Err(refusal));
        }
        with_store!(&self.store, core => core.issued_to(&scope.purposes, period, audience))
    }

    /// Where `AS REPORTED IN <certificate>` pins `period`'s reads (plan
    /// §7.4): the known-at of a retained trunk statement certificate that
    /// reports `period` (FA-REF-174 otherwise), read under `capability`.
    pub fn reported_in(
        &self,
        capability: &fa_journal::Capability,
        certificate: &[u8; 32],
        period: &str,
    ) -> Outcome<fgdb_types::CommitSeq> {
        let purposes = self.purposes();
        with_store!(&self.store, core => self.runtime.block_on(core.reported_in(
            &purposes, capability, certificate, period,
        )))
    }

    /// Read the exact retained statement behind `AS REPORTED IN`, preserving
    /// the approved custom layout, valuation basis and presentation settings.
    /// The certificate must report `period` and belong to this book's trunk.
    pub fn reported_statement(
        &self,
        capability: &fa_journal::Capability,
        certificate: &[u8; 32],
        period: &str,
    ) -> Outcome<crate::ReportCertificate> {
        let purposes = self.purposes();
        with_store!(&self.store, core => self.runtime.block_on(core.reported_statement(
            &purposes, capability, certificate, period,
        )))
    }

    /// Every statement issuance of `period`, by ordinal, or of the book.
    pub fn statement_issuances(
        &self,
        capability: &fa_policy::Capability,
        period: Option<&str>,
    ) -> Outcome<Vec<fa_journal::IssuanceRecord>> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.statement_issuances(&scope.purposes, period))?,
        ))
    }

    /// Open a restatement case over `periods` (plan §8.3, Appendix B
    /// `OpenRestatementCase`, bead fa-75j4): numbered next among the book's
    /// cases, `Proposed` (or `Determined` when the determination is given).
    #[allow(clippy::too_many_arguments)]
    pub fn open_case(
        &mut self,
        capability: fa_journal::Capability,
        kind: fa_journal::CaseKind,
        periods: Vec<String>,
        narrative: Option<fa_model::Oid>,
        determination: Option<fa_journal::Determination>,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::CaseRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.open_case(
            &purposes, capability, kind, periods, narrative, determination, effective_date,
            idempotency_key,
        )))
    }

    /// Record case `ordinal`'s determination (plan §8.3, bead fa-75j4).
    pub fn determine_case(
        &mut self,
        capability: fa_journal::Capability,
        ordinal: u32,
        determination: fa_journal::Determination,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::CaseRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.determine_case(
            &purposes, capability, ordinal, determination, effective_date, idempotency_key,
        )))
    }

    /// Rehearse case `ordinal` on a scenario (plan §8.3: Determined →
    /// Rehearsed, "with the as-reported-vs-as-restated diff certificate
    /// attached"). `certificate` is the scenario's diff certificate (`fa
    /// scenario diff --certify`): it is replayed in full and retained in the
    /// book under its digest (read and produce), then the Rehearse record
    /// (restate) journals the scenario, the retained certificate, the fork
    /// and the periods the diff covers, which must include every period the
    /// case affects. `restate` is judged before the replay writes anything.
    pub fn rehearse_case(
        &mut self,
        capability: fa_journal::Capability,
        ordinal: u32,
        certificate: &crate::ScenarioDiffCertificate,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::CaseRecorded> {
        if let Err(denial) = fa_policy::require(
            &capability,
            fa_policy::Op::Restate,
            "rehearsing a restatement case",
        ) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        let periods = match &certificate.trunk().selection {
            crate::ReportSelection::TrialBalance(
                crate::TrialBalanceSelection::Periods(periods)
                | crate::TrialBalanceSelection::Activity(periods),
            ) => periods.clone(),
            _ => {
                return Ok(Err(fa_journal::Refusal::new(
                    fa_journal::refusal::code::CASE_REHEARSAL,
                    fa_journal::exit::REFUSAL,
                    "a rehearsal's diff certificate compares named periods; this one does not",
                    "plan §8.3 (Rehearsed: with the as-reported-vs-as-restated diff certificate attached)",
                    "certify the scenario's diff with --period <code> for every period the case affects",
                )));
            }
        };
        let principal = capability.holder();
        let retained = match self.retain_scenario_diff(principal, &capability, certificate)? {
            Ok(retained) => retained,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let rehearsal = fa_journal::Rehearsal {
            scenario: certificate.name().to_string(),
            certificate: retained.digest,
            fork_at: certificate.trunk().known_at,
            periods,
            intents: certificate.intents().to_vec(),
        };
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.rehearse_case(
            &purposes, capability, ordinal, rehearsal, effective_date, idempotency_key,
        )))
    }

    /// The effect manifest a Rehearsed case's approvers approve (plan §8.3):
    /// each entry the case will post (its Plan record, intent digest and
    /// planner) under the case's body and rehearsal. `fa approve --proposal`
    /// over its digest records an approval.
    pub fn case_manifest(
        &self,
        capability: &fa_policy::Capability,
        ordinal: u32,
    ) -> Outcome<fa_journal::CaseManifest> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        with_store!(&self.store, core => core.case_manifest(&scope.purposes, ordinal))
    }

    /// Approve case `ordinal` (plan §8.3: Rehearsed → Approved, "dual control,
    /// by principals … neither of whom prepared any entry in the case").
    /// `approvals` are Approval vertices of the manifest's digest; the
    /// `case-approve` rule (restate preparer, two Human approvers) decides
    /// them at commit with the manifest's planners as the case's preparers.
    pub fn approve_case(
        &mut self,
        capability: fa_journal::Capability,
        ordinal: u32,
        approvals: Vec<VId>,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::CaseRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.approve_case(
            &purposes, capability, ordinal, approvals, effective_date, idempotency_key,
        )))
    }

    /// Post case `ordinal` (plan §8.3: Approved → Posted, "the case's
    /// entries commit in one batch"). Each manifest entry is the planned
    /// intent as the case's class under `capability`'s holder, carrying
    /// extension 23 `fa:case-member:v1`, through every posting law: its
    /// matrix row and SoD rule are decided over the case's approvals, with
    /// the poster as preparer and the planners as the case's preparers. The
    /// entries, the Post record and the case's state change are one commit,
    /// and a case's entry reaches trunk no other way. Every kind posts: a
    /// PriorPeriodAdjustment case's entries are new; a Revision's (Revises)
    /// and a Restatement's or PolicyChangeRetrospective's (Restates) each
    /// supersede one standing target with delta legs.
    pub fn post_case(
        &mut self,
        capability: fa_journal::Capability,
        ordinal: u32,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::CaseRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.post_case(
            &purposes, capability, ordinal, effective_date, idempotency_key,
        )))
    }

    /// Disclose case `ordinal` (plan §8.3: Posted → Disclosed, "the
    /// disclosure document is attested") in `document`: a Disclosure
    /// document of this book over which a principal other than its uploader
    /// has recorded a Reviewed attestation ([`Book::record_review`]). Both
    /// are read as point witnesses in the record's transaction; anything
    /// else is FA-REF-179. Every expected original-report-to-Post statement
    /// comparison must be retained and supplied explicitly. Each exact question
    /// and both sources are validated before publication (FA-REF-203 otherwise).
    #[allow(clippy::too_many_arguments)]
    pub fn disclose_case(
        &mut self,
        capability: fa_journal::Capability,
        ordinal: u32,
        document: fa_model::Oid,
        comparisons: &[[u8; 32]],
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::CaseRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.disclose_case(
            &purposes, capability, ordinal, document, comparisons, effective_date, idempotency_key,
        )))
    }

    /// Disclose every mandatory statement comparison and optional complete
    /// equity questions at the case's atomic Post. Each supplemental comparison
    /// must concern an actual current posting period of a prior-period
    /// adjustment and replay against its independently supplied request.
    #[allow(clippy::too_many_arguments)]
    pub fn disclose_case_with_equity(
        &mut self,
        capability: fa_journal::Capability,
        ordinal: u32,
        document: fa_model::Oid,
        comparisons: &[[u8; 32]],
        equity: &[crate::CaseEquityDisclosureComparison],
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::CaseRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.disclose_case_with_equity(
            &purposes, capability, ordinal, document, comparisons, equity, effective_date, idempotency_key,
        )))
    }

    /// Close case `ordinal` (plan §8.3: Disclosed → Closed), its last record.
    pub fn close_case(
        &mut self,
        capability: fa_journal::Capability,
        ordinal: u32,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::CaseRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.close_case(
            &purposes, capability, ordinal, effective_date, idempotency_key,
        )))
    }

    /// Restatement case `ordinal` as its records state it.
    pub fn case(
        &self,
        capability: &fa_policy::Capability,
        ordinal: u32,
    ) -> Outcome<Option<fa_journal::CaseView>> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.case(&scope.purposes, ordinal))?,
        ))
    }

    /// Fixed original-reporting-versus-Post questions for a correction case,
    /// including the source evidence and the opening balance sheet.
    pub fn case_statement_diff_requests(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        ordinal: u32,
        audience: Option<fa_journal::IssuedTo>,
    ) -> Outcome<Vec<crate::CaseStatementDiffRequest>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.case_statement_diff_requests(
            &purposes, principal, capability, ordinal, audience,
        )))
    }

    /// Select the explicit equity question for one actual PPA posting period.
    /// Its before side is immediately before Post, never an issuance claim.
    pub fn case_equity_diff_request(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        ordinal: u32,
        selection: &crate::CaseEquityComparisonSelection,
    ) -> Outcome<crate::EquityRollForwardDiffRequest> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.case_equity_diff_request(
            &purposes, principal, capability, ordinal, selection,
        )))
    }

    /// Read the case-bound current-period equity effect without Produce
    /// authority or certificate retention. Both reports use the same existing
    /// equity engine and the exact case Post frontiers.
    pub fn case_equity_diff(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        ordinal: u32,
        selection: &crate::CaseEquityComparisonSelection,
    ) -> Outcome<(
        crate::EquityRollForwardDiffRequest,
        crate::EquityRollForwardDiff,
    )> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.case_equity_diff(
            &purposes, principal, capability, ordinal, selection,
        )))
    }

    /// Read one fixed case statement comparison, including an approved custom
    /// layout, under current Read authority. This does not certify or publish.
    pub fn case_statement_diff(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        question: &crate::CaseStatementDiffRequest,
    ) -> Outcome<crate::StatementDiff> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.case_statement_diff(
            &purposes, principal, capability, question,
        )))
    }

    /// Certify one fixed case comparison and preserve its exact originally
    /// issued source certificate when that source asks the selected question.
    pub fn certify_case_statement_diff(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        question: &crate::CaseStatementDiffRequest,
    ) -> Outcome<crate::CertifiedStatementDiff> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.certify_case_statement_diff(
            &purposes, principal, capability, question,
        )))
    }

    /// Every restatement case of the book, by ordinal.
    pub fn cases(&self, capability: &fa_policy::Capability) -> Outcome<Vec<fa_journal::CaseView>> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.cases(&scope.purposes))?,
        ))
    }

    /// Total unmatched bank statement lines across all retained bank imports at
    /// the head, and the first manifest with unmatched lines (in import order).
    pub fn unmatched_bank_lines(
        &self,
        capability: &fa_policy::Capability,
    ) -> Outcome<(usize, Option<fa_model::Oid>)> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.unmatched_bank_lines(&scope.purposes))?,
        ))
    }

    /// Open the production profile of `profile.matter` (plan §13.2, bead
    /// fa-6l9): its Bates prefix and first number, journaled once per matter.
    pub fn open_production(
        &mut self,
        capability: fa_journal::Capability,
        profile: fa_journal::ProductionProfile,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::ProductionOpened> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.open_production(
            &purposes, capability, profile, effective_date, idempotency_key,
        )))
    }

    /// Produce `documents` in `matter`: each document the matter has not
    /// produced receives the next Bates numbers, journaled by one Produce
    /// record; a produced document keeps its range.
    pub fn produce(
        &mut self,
        capability: fa_journal::Capability,
        matter: &str,
        documents: Vec<fa_journal::ProducedDocument>,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::Produced> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.produce(
            &purposes, capability, matter, documents, effective_date, idempotency_key,
        )))
    }

    /// The production profile of `matter` and every range it assigned.
    /// One matter's production profile and every Bates range assigned under it.
    /// Admits whole-book `Read` or current trunk `Produce` (`ProductionControl`).
    pub fn production(
        &self,
        capability: &fa_policy::Capability,
        matter: &str,
    ) -> Outcome<Option<fa_journal::ProductionView>> {
        let purposes = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope.purposes,
            Err(read_refusal) => {
                if fa_policy::admit_class(
                    capability,
                    &fa_policy::Intent {
                        principal: capability.holder(),
                        trunk: true,
                        op: fa_policy::Op::Produce,
                        book: self.context().book_id,
                        legs: &[],
                    },
                    fa_model::EntryClass::PRODUCTION_CONTROL,
                )
                .is_ok()
                {
                    match self.admit_current(capability)? {
                        Ok(()) => self.purposes(),
                        Err(refusal) => return Ok(Err(refusal)),
                    }
                } else {
                    return Ok(Err(read_refusal));
                }
            }
        };
        Ok(Ok(
            with_store!(&self.store, core => core.production(&purposes, matter))?,
        ))
    }

    pub(crate) fn production_internal(
        &self,
        matter: &str,
    ) -> Result<Option<fa_journal::ProductionView>, BookError> {
        with_store!(&self.store, core => core.production(&self.purposes(), matter))
    }

    /// Every matter's production profile.
    pub fn productions(
        &self,
        capability: &fa_policy::Capability,
    ) -> Outcome<Vec<fa_journal::ProductionView>> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.productions(&scope.purposes))?,
        ))
    }

    /// Every matter's Bates range for `document`.
    pub fn document_bates_ranges(
        &self,
        capability: &fa_policy::Capability,
        document: &fa_model::Oid,
    ) -> Outcome<Vec<(fa_journal::ProductionProfile, fa_journal::RecordedRange)>> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.document_bates_ranges(&scope.purposes, document))?,
        ))
    }

    /// Mark `document` as exhibit `label` in `matter` (plan §13.2, Appendix B
    /// `MarkExhibit`).
    pub fn mark_exhibit(
        &mut self,
        capability: fa_journal::Capability,
        matter: &str,
        document: fa_model::Oid,
        label: &str,
    ) -> Outcome<fa_journal::ExhibitMarkedOutcome> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.mark_exhibit(
            &purposes, capability, matter, document, label,
        )))
    }

    /// Open the engagement `profile.engagement` (plan §11.12, bead fa-zgn):
    /// its kind, scope periods and stated materiality parameters.
    pub fn open_engagement(
        &mut self,
        capability: fa_journal::Capability,
        profile: fa_journal::EngagementProfile,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::EngagementOpened> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.open_engagement(
            &purposes, capability, profile, effective_date, idempotency_key,
        )))
    }

    /// Propose a draft correcting entry in `engagement`; it never posts.
    #[allow(clippy::too_many_arguments)]
    pub fn propose_adjustment(
        &mut self,
        capability: fa_journal::Capability,
        engagement: &str,
        effective_date: DateDay,
        legs: Vec<fa_journal::ProposalLeg>,
        description: &str,
        record_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::AdjustmentProposed> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.propose_adjustment(
            &purposes, capability, engagement, effective_date, legs, description, record_date,
            idempotency_key,
        )))
    }

    /// Book or pass proposal `ordinal` of `engagement`, once.
    pub fn decide_adjustment(
        &mut self,
        capability: fa_journal::Capability,
        engagement: &str,
        ordinal: u32,
        decision: fa_journal::AdjustmentDecision,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::AdjustmentDecided> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.decide_adjustment(
            &purposes, capability, engagement, ordinal, decision, effective_date, idempotency_key,
        )))
    }

    /// File `document` in `engagement`'s workpaper index, once.
    pub fn file_workpaper(
        &mut self,
        capability: fa_journal::Capability,
        engagement: &str,
        document: fa_model::Oid,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::WorkpaperFiled> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.file_workpaper(
            &purposes, capability, engagement, document, effective_date, idempotency_key,
        )))
    }

    /// File the Lantern finding `finding` in `engagement`'s index, once.
    pub fn file_finding(
        &mut self,
        capability: fa_journal::Capability,
        engagement: &str,
        finding: VId,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::FindingFiled> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.file_finding(
            &purposes, capability, engagement, finding, effective_date, idempotency_key,
        )))
    }

    /// Journal `engagement`'s documentation completion, once (AS 1215.15).
    pub fn complete_documentation(
        &mut self,
        capability: fa_journal::Capability,
        engagement: &str,
        report_release: Option<DateDay>,
        completion_day: DateDay,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::DocumentationCompleted> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.complete_documentation(
            &purposes, capability, engagement, report_release, completion_day, effective_date,
            idempotency_key,
        )))
    }

    /// Journal `engagement`'s carry-forward of `prior`'s uncorrected
    /// misstatements (plan §11.12, SAB 108).
    #[allow(clippy::too_many_arguments)]
    pub fn carry_forward(
        &mut self,
        capability: fa_journal::Capability,
        engagement: &str,
        prior: &str,
        turned_around: Vec<u32>,
        corrected: Vec<u32>,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::CarriedForward> {
        self.carry_forward_qualified(
            capability,
            engagement,
            prior,
            turned_around,
            corrected,
            Vec::new(),
            Vec::new(),
            effective_date,
            idempotency_key,
        )
    }

    /// Carry forward the complete unresolved ancestry of `prior`. Qualified
    /// source identities can turn around or correct older inherited items;
    /// bare ordinals always refer to `prior`'s own proposals.
    #[allow(clippy::too_many_arguments)]
    pub fn carry_forward_qualified(
        &mut self,
        capability: fa_journal::Capability,
        engagement: &str,
        prior: &str,
        turned_around: Vec<u32>,
        corrected: Vec<u32>,
        turned_around_sources: Vec<fa_journal::CarryForwardSource>,
        corrected_sources: Vec<fa_journal::CarryForwardSource>,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::CarriedForward> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.carry_forward_qualified(
            &purposes, capability, engagement, prior, turned_around, corrected,
            turned_around_sources, corrected_sources, effective_date,
            idempotency_key,
        )))
    }

    /// The engagement `engagement` and every proposal it journaled.
    fn admit_engagement_read(
        &self,
        capability: &fa_policy::Capability,
    ) -> Outcome<fgdb_types::PurposeContexts> {
        match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => Ok(Ok(scope.purposes)),
            Err(read_refusal) => {
                if fa_policy::admit_class(
                    capability,
                    &fa_policy::Intent {
                        principal: capability.holder(),
                        trunk: true,
                        op: fa_policy::Op::Produce,
                        book: self.context().book_id,
                        legs: &[],
                    },
                    fa_model::EntryClass::ENGAGEMENT_CONTROL,
                )
                .is_ok()
                {
                    match self.admit_current(capability)? {
                        Ok(()) => Ok(Ok(self.purposes())),
                        Err(refusal) => Ok(Err(refusal)),
                    }
                } else {
                    Ok(Err(read_refusal))
                }
            }
        }
    }

    /// One engagement's profile and recorded lifecycle controls.
    /// Admits whole-book `Read` or current trunk `Produce` (`EngagementControl`).
    pub fn engagement(
        &self,
        capability: &fa_policy::Capability,
        engagement: &str,
    ) -> Outcome<Option<fa_journal::EngagementView>> {
        let purposes = match self.admit_engagement_read(capability)? {
            Ok(purposes) => purposes,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.engagement(&purposes, engagement))?,
        ))
    }

    /// Every engagement of the book.
    /// Admits whole-book `Read` or current trunk `Produce` (`EngagementControl`).
    pub fn engagements(
        &self,
        capability: &fa_policy::Capability,
    ) -> Outcome<Vec<fa_journal::EngagementView>> {
        let purposes = match self.admit_engagement_read(capability)? {
            Ok(purposes) => purposes,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.engagements(&purposes))?,
        ))
    }

    /// The summary of uncorrected misstatements of `engagement` (plan
    /// §11.12): its uncorrected proposals' and the out-of-period corrections'
    /// effects by line, in the engagement's unit, against the stated
    /// parameters. `None` when there is no such engagement.
    pub fn uncorrected_misstatements(
        &self,
        capability: &fa_policy::Capability,
        engagement: &str,
    ) -> Outcome<Option<fa_journal::UncorrectedSummary>> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(self
            .uncorrected_inputs(&scope.purposes, engagement)?
            .map(|inputs| inputs.summary)))
    }

    /// Reconstruct each engagement in the bounded ancestry once. Every
    /// ancestor's own out-of-period corrections affect its rollover only;
    /// only unresolved source proposals continue into the next engagement.
    fn uncorrected_inputs(
        &self,
        purposes: &PurposeContexts,
        engagement: &str,
    ) -> Result<Option<UncorrectedInputs>, BookError> {
        let Some(mut chain) = with_store!(&self.store, core => core.uncorrected_engagement_chain(
            purposes, engagement,
        ))?
        else {
            return Ok(None);
        };
        let view = chain.pop().ok_or_else(|| {
            BookError::Kernel(fa_journal::KernelError::Corrupt(
                "an engagement's SUD source ancestry is empty".into(),
            ))
        })?;
        let types: std::collections::BTreeMap<u128, fa_model::AccountType> =
            with_store!(&self.store, core => core.accounts(purposes))?
                .into_iter()
                .map(|row| (row.vid.0, fa_model::AccountType(row.account_type)))
                .collect();
        let account_type = |vid: VId| types.get(&vid.0).copied();
        let mut prior_summary = None;
        let mut source_proposals = std::collections::BTreeMap::new();
        for source in chain {
            let corrections = with_store!(&self.store, core => core.out_of_period_corrections(
                purposes, &source.profile.scope_periods,
            ))?;
            prior_summary = Some(fa_journal::uncorrected_misstatements(
                &source,
                &corrections,
                prior_summary.as_ref(),
                account_type,
            )?);
            for proposal in source.proposals {
                source_proposals.insert(
                    fa_journal::CarryForwardSource {
                        engagement: source.vid,
                        ordinal: proposal.proposal.ordinal,
                    },
                    proposal.proposal,
                );
            }
        }
        let corrections = with_store!(&self.store, core => core.out_of_period_corrections(
            purposes, &view.profile.scope_periods,
        ))?;
        let summary = fa_journal::uncorrected_misstatements(
            &view,
            &corrections,
            prior_summary.as_ref(),
            account_type,
        )?;
        Ok(Some(UncorrectedInputs {
            view,
            corrections,
            source_proposals,
            summary,
        }))
    }

    /// The summary of uncorrected misstatements per statement line (plan
    /// §11.12, SAB 108): the uncorrected proposals' legs in the engagement's
    /// unit attributed to the lines of `income_statement` (the rollover
    /// method) and of `balance_sheet` (the iron curtain method), each a
    /// definition name `fa statement lint` takes. A covered account that
    /// maps to no line, or to several, is refused with the lint to run.
    /// Out-of-period corrections are on the income statement, reversed. A
    /// carry-forward's turned-around items are on the income statement,
    /// reversed; its still-uncorrected items are on the balance sheet, their
    /// income legs on the equity account the book's closing routes (read
    /// under `capability` at the engagement's last scope day) send them to,
    /// since that income is in opening retained earnings by now; an income
    /// account with no route is refused, naming it.
    pub fn uncorrected_by_line(
        &self,
        engagement: &str,
        income_statement: &str,
        balance_sheet: &str,
        capability: &fa_policy::Capability,
    ) -> Outcome<Option<(crate::UncorrectedStatement, crate::UncorrectedStatement)>> {
        use fa_statements::StatementKind;
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let Some(UncorrectedInputs {
            view,
            corrections,
            source_proposals,
            summary,
        }) = self.uncorrected_inputs(&scope.purposes, engagement)?
        else {
            return Ok(Ok(None));
        };
        let resolve = |name: &str, kind: StatementKind| {
            let definition = crate::statements::mapping_definition(name)?;
            if definition.kind == kind {
                Ok(definition)
            } else {
                Err(crate::statements::invalid(format!(
                    "`{name}` is a {} definition, not a {}",
                    definition.kind.name(),
                    kind.name()
                )))
            }
        };
        let income_definition = match resolve(income_statement, StatementKind::IncomeStatement) {
            Ok(definition) => definition,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let balance_definition = match resolve(balance_sheet, StatementKind::BalanceSheet) {
            Ok(definition) => definition,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let accounts: std::collections::BTreeMap<u128, fa_statements::Account> =
            with_store!(&self.store, core => core.accounts(&scope.purposes))?
                .into_iter()
                .map(|row| {
                    (
                        row.vid.0,
                        fa_statements::Account {
                            id: row.vid.0,
                            code: row.code,
                            name: row.name,
                            account_type: row.account_type,
                            is_leaf: row.is_leaf,
                        },
                    )
                })
                .collect();
        let uncorrected: std::collections::BTreeSet<u32> =
            summary.items.iter().map(|item| item.ordinal).collect();
        let legs: Vec<(u128, fa_money::Side, i128)> = view
            .proposals
            .iter()
            .filter(|p| uncorrected.contains(&p.proposal.ordinal))
            .flat_map(|p| p.proposal.legs.iter())
            .filter(|leg| leg.amount.unit == view.profile.unit)
            .map(|leg| (leg.account.0, leg.side, leg.amount.mantissa))
            .collect();
        // An out-of-period correction misstates this period's income: the
        // rollover lines take its legs reversed. The period-end balance
        // sheet it corrected carries nothing for it.
        let mut rollover_legs: Vec<(u128, fa_money::Side, i128)> = corrections
            .iter()
            .flat_map(|c| c.legs.iter())
            .filter(|leg| leg.amount.unit == view.profile.unit)
            .map(|leg| (leg.account.0, leg.side.flipped(), leg.amount.mantissa))
            .chain(legs.iter().copied())
            .collect();
        let mut balance_legs = legs;
        if !summary.carried.is_empty() {
            match self.carried_lines(&view, &source_proposals, &summary, &accounts, capability)? {
                Ok((rollover, balance)) => {
                    rollover_legs.extend(rollover);
                    balance_legs.extend(balance);
                }
                Err(refusal) => return Ok(Err(refusal)),
            }
        }
        let income =
            crate::statements::uncorrected_statement(&income_definition, &accounts, &rollover_legs);
        Ok(income.and_then(|income| {
            crate::statements::uncorrected_statement(&balance_definition, &accounts, &balance_legs)
                .map(|balance| Some((income, balance)))
        }))
    }

    /// The carried items' legs for the statement lines: a turned-around
    /// item's prior legs reversed for the income statement; a still-uncorrected
    /// item's prior legs for the balance sheet, each income leg moved to the
    /// equity account the closing routes in effect at the engagement's last
    /// scope day send its account to.
    #[allow(clippy::type_complexity)]
    fn carried_lines(
        &self,
        view: &fa_journal::EngagementView,
        source_proposals: &std::collections::BTreeMap<
            fa_journal::CarryForwardSource,
            fa_journal::ProposedAdjustment,
        >,
        summary: &fa_journal::UncorrectedSummary,
        accounts: &std::collections::BTreeMap<u128, fa_statements::Account>,
        capability: &fa_policy::Capability,
    ) -> Outcome<(
        Vec<(u128, fa_money::Side, i128)>,
        Vec<(u128, fa_money::Side, i128)>,
    )> {
        let unit = view.profile.unit;
        let last_day = view
            .profile
            .scope_periods
            .iter()
            .filter_map(|code| fa_journal::policy::calendar_period(self.context(), code))
            .map(|period| period.end)
            .max()
            .and_then(|end| end.0.checked_sub(1).map(DateDay))
            .ok_or_else(|| {
                BookError::Kernel(fa_journal::KernelError::Corrupt(format!(
                    "engagement `{}` has no scope period in the calendar",
                    view.profile.engagement
                )))
            })?;
        let routes = match self.closing_routes_at(last_day, None, capability)? {
            Ok(routes) => routes.map(|r| r.routes).unwrap_or_default(),
            Err(refusal) => return Ok(Err(refusal)),
        };
        let income_type = |id: u128| {
            accounts.get(&id).is_some_and(|a| {
                a.account_type == fa_model::AccountType::REVENUE.0
                    || a.account_type == fa_model::AccountType::EXPENSE.0
            })
        };
        let mut rollover = Vec::new();
        let mut balance = Vec::new();
        for item in &summary.carried {
            let proposal = source_proposals.get(&item.source).ok_or_else(|| {
                BookError::Kernel(fa_journal::KernelError::Corrupt(format!(
                    "carried source proposal {:032x}:{} has no original legs in the SUD ancestry",
                    item.source.engagement.0, item.source.ordinal
                )))
            })?;
            let legs = proposal.legs.iter().filter(|leg| leg.amount.unit == unit);
            match item.carried {
                fa_journal::Carried::TurnedAround => rollover.extend(
                    legs.map(|leg| (leg.account.0, leg.side.flipped(), leg.amount.mantissa)),
                ),
                fa_journal::Carried::Uncorrected => {
                    for leg in legs {
                        let account = if income_type(leg.account.0) {
                            match routes.get(&leg.account) {
                                Some(equity) => equity.0,
                                None => {
                                    let code = accounts.get(&leg.account.0).map_or_else(
                                        || format!("{:032x}", leg.account.0),
                                        |a| a.code.clone(),
                                    );
                                    return Ok(Err(fa_journal::Refusal::new(
                                        fa_journal::refusal::code::STRUCTURE,
                                        fa_journal::exit::USAGE,
                                        format!(
                                            "carried source proposal {:032x}:{} names income account `{code}`, which no closing route sends to equity at {}: its prior income is in opening retained earnings, and the balance sheet lines need that account",
                                            item.source.engagement.0,
                                            item.source.ordinal,
                                            last_day.render()
                                        ),
                                        "plan §11.12 (SAB 108 iron curtain), §7.5 (closing routes)",
                                        format!(
                                            "journal the routes with `fa close map --route {code}:<equity code>... --effective-from <date> --key <key>`"
                                        ),
                                    )));
                                }
                            }
                        } else {
                            leg.account.0
                        };
                        balance.push((account, leg.side, leg.amount.mantissa));
                    }
                }
                fa_journal::Carried::Corrected => {}
            }
        }
        Ok(Ok((rollover, balance)))
    }

    /// Fork the scenario `name` over the trunk prefix at `fork.at` (the head
    /// when absent): plan §15.2, Appendix B `ForkScenario`, fa-k07b.
    pub fn open_scenario(
        &mut self,
        capability: fa_journal::Capability,
        name: &str,
        fork: fa_journal::ScenarioFork,
        effective_date: DateDay,
        description: &str,
    ) -> Outcome<fa_journal::ScenarioRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.open_scenario(
            &purposes, capability, name, fork, effective_date, description,
        )))
    }

    /// Fork the receivership (plan §15.6 "The trustee or receiver takes
    /// over", fa-k07b): admitted on `receivership`, `hold` and `post` before
    /// anything is read; then a book-scope legal hold over everything
    /// recorded through the appointment sequence `at` (the head when absent)
    /// on the order `authority`, and the `receivership` scenario forked at
    /// that sequence with the order as its assumption document. The estate
    /// posts in it with `--scenario receivership` until substrate branches
    /// land (Appendix H R-BR).
    pub fn fork_receivership(
        &mut self,
        capability: fa_journal::Capability,
        authority: fa_model::Oid,
        at: Option<CommitSeq>,
        effective_date: DateDay,
        description: &str,
    ) -> Outcome<fa_journal::ReceivershipForked> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.fork_receivership(
            &purposes, capability, authority, at, effective_date, description,
        )))
    }

    /// Admit `capability` to change the REA schema (party, instrument, legal
    /// entity, external id, identifiers) before the change reads anything
    /// (doctrine 8).
    pub fn admit_rea_change(
        &self,
        principal_ref: VId,
        capability: &fa_journal::Capability,
    ) -> Outcome<()> {
        with_store!(&self.store, core => core.admit_rea_change(&self.purposes(), principal_ref, capability))
    }

    /// Admit `capability` to run an intent in a scenario, before the scenario
    /// is read or materialized (doctrine 8).
    pub fn admit_scenario_plan(&self, capability: &fa_journal::Capability) -> Outcome<()> {
        with_store!(&self.store, core => core.admit_scenario_plan(&self.purposes(), capability))
    }

    /// Admit `intent` into the scenario `name` before anything is rehearsed
    /// for it (doctrine 8): every check of the Plan record but the write.
    /// `Some` is the recorded outcome of an identical retry.
    pub fn admit_scenario_intent(
        &self,
        name: &str,
        intent: &fa_journal::PostIntent,
        capability: &fa_journal::Capability,
    ) -> Outcome<Option<fa_journal::ScenarioRecorded>> {
        with_store!(&self.store, core => core.admit_scenario_intent(&self.purposes(), name, intent, capability))
    }

    /// Admit current authority over each candidate before a typed command
    /// observes scenario history. This checks neither scenario ownership,
    /// state, membership nor intent positions and does not authorize a Plan
    /// publication; the complete single-intent or batch writer checks those.
    pub fn admit_scenario_candidates(
        &self,
        name: &str,
        intents: &[fa_journal::PostIntent],
        capability: &fa_journal::Capability,
    ) -> Outcome<()> {
        with_store!(&self.store, core => core.admit_scenario_candidates(
            &self.purposes(), name, intents, capability,
        ))
    }

    /// Admit a complete scenario operation before observing or replaying its
    /// history. An exact retry returns the original complete group receipt.
    pub fn admit_scenario_batch(
        &self,
        name: &str,
        batch: &fa_journal::PostBatch,
        capability: &fa_journal::Capability,
    ) -> Outcome<Option<fa_journal::ScenarioRecorded>> {
        with_store!(&self.store, core => core.admit_scenario_batch(
            &self.purposes(), name, batch, capability,
        ))
    }

    pub(crate) fn record_scenario_batch(
        &mut self,
        capability: fa_journal::Capability,
        name: &str,
        batch: fa_journal::PostBatch,
    ) -> Outcome<fa_journal::ScenarioRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.record_scenario_batch(
            &purposes, capability, name, batch,
        )))
    }

    /// Journal `intent` into the open scenario `name` without rehearsing it.
    /// Crate-private: [`Book::run_in_scenario`] is the public path, which
    /// rehearses on the materialization first.
    pub(crate) fn record_scenario_intent(
        &mut self,
        capability: fa_journal::Capability,
        name: &str,
        intent: fa_journal::PostIntent,
    ) -> Outcome<fa_journal::ScenarioRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.record_scenario_intent(
            &purposes, capability, name, intent,
        )))
    }

    /// Discard the open scenario `name`; nothing is deleted.
    pub fn discard_scenario(
        &mut self,
        capability: fa_journal::Capability,
        name: &str,
        effective_date: DateDay,
        description: &str,
    ) -> Outcome<fa_journal::ScenarioRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.discard_scenario(
            &purposes, capability, name, effective_date, description,
        )))
    }

    /// The scenario `name` as its records state it, under current whole-book Read authority.
    pub fn scenario(
        &self,
        capability: &fa_policy::Capability,
        name: &str,
    ) -> Outcome<Option<fa_journal::ScenarioView>> {
        with_store!(&self.store, core => core.scenario(&self.purposes(), capability, name))
    }

    pub(crate) fn scenario_internal(
        &self,
        name: &str,
    ) -> Result<Option<fa_journal::ScenarioView>, BookError> {
        with_store!(&self.store, core => core.scenario_internal(&self.purposes(), name))
    }

    /// Every scenario of the book, under current whole-book Read authority.
    pub fn scenarios(
        &self,
        capability: &fa_policy::Capability,
    ) -> Outcome<Vec<fa_journal::ScenarioView>> {
        with_store!(&self.store, core => core.scenarios(&self.purposes(), capability))
    }

    /// Post one entry under the accounting laws (plan §5).
    pub fn post(&mut self, req: PostRequest) -> Outcome<Posted> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.post(&purposes, req)))
    }

    /// Post a correction: the exact Reversal of a target and its corrected
    /// Replacement, both or neither, at one commit sequence (plan §8.2,
    /// FA-INV-08.replacement-paired).
    pub fn post_replacement_pair(
        &mut self,
        reversal: PostRequest,
        replacement: PostRequest,
    ) -> Outcome<(Posted, Posted)> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.post_replacement_pair(&purposes, reversal, replacement)
        ))
    }

    /// Rehearse an exact reversal and replacement together without writing.
    /// Their sealed requests and native effects travel in one portable plan.
    pub fn plan_replacement(
        &mut self,
        reversal: fa_intents::PostIntent,
        replacement: fa_intents::PostIntent,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_intents::ReplacementPlan> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.plan_replacement_with_history(&purposes, reversal, replacement, capability)
        ))
    }

    /// Commit both members of a reviewed correction and their retaining
    /// certificate atomically; exact retries return the original pair.
    pub fn commit_replacement_plan(
        &mut self,
        plan: fa_intents::ReplacementPlan,
        capability: &fa_journal::Capability,
    ) -> Outcome<(Posted, Posted)> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.commit_replacement_plan(&purposes, plan, capability)))
    }

    /// Resolve a balancing request's available amount for a sealed approval
    /// review. This publishes nothing and grants no posting permission. Restore
    /// its request form, run `plan`, and require the reviewed proposal digest
    /// before committing; a changed amount requires a new review and approvals.
    pub fn review_balancing(
        &mut self,
        proposal: fa_model::EntryPayload,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_model::EntryPayload> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => core.review_balancing(&purposes, proposal, capability))
    }

    /// Rehearse an intent through the posting kernel without publishing.
    ///
    /// The portable plan retains the original sealed proposal and approvals,
    /// and binds the actual staged effects to this book's current sequence
    /// and the supplied capability. This first slice requires any necessary
    /// approvals to exist already; an intervening publication requires a new
    /// plan. Planning neither records an entry nor consumes its idempotency key.
    pub fn plan(
        &mut self,
        intent: fa_intents::PostIntent,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_intents::PostPlan> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.plan_with_history(&purposes, intent, capability)
        ))
    }

    /// The dry-run warnings about `plan` (plan §5.1; see
    /// [`crate::plan_warnings`]), read at its snapshot. `capability` is the
    /// one that planned it; the duplicate check needs it to read the book.
    pub fn plan_warnings(
        &self,
        plan: &fa_intents::PostPlan,
        capability: &fa_journal::Capability,
    ) -> Result<crate::PlanWarnings, BookError> {
        with_store!(&self.store, core => core.plan_warnings(&self.purposes(), plan, capability))
    }

    /// Commit the exact rehearsed intent under the caller's current authority.
    ///
    /// The kernel authenticates the plan, repeats its accounting and authority
    /// checks, and compares the staged effects before publishing. It retains
    /// the plan as an immutable graph certificate linked to the entry in the
    /// same transaction. Its public digest is a locator, not a native object
    /// ID; the entry's native `plan_certificate` envelope field remains absent.
    /// An exact retry returns the original recorded entry without writing.
    pub fn commit_plan(
        &mut self,
        plan: fa_intents::PostPlan,
        capability: &fa_journal::Capability,
    ) -> Outcome<Posted> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.commit_plan(
            &purposes, plan, capability,
        )))
    }

    /// What a stale plan's PlanInvalidated carries (plan §10.4: refused
    /// "with `PlanInvalidated {changed: [...]}` and a fresh plan, never
    /// silently re-planned"): the stale plan's own intent rehearsed again
    /// under `capability` at the current head, and the certificate fields
    /// that differ. Nothing is committed; committing the fresh plan is the
    /// caller's explicit act. A refused rehearsal (the period closed, the
    /// key recorded meanwhile) is returned as the refusal it is.
    pub fn replan(
        &mut self,
        stale: &fa_intents::PostPlan,
        capability: &fa_journal::Capability,
    ) -> Outcome<Replanned> {
        let plan = match self.plan(stale.intent().clone(), capability)? {
            Ok(plan) => plan,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let changed = named_changes(post_plan_changes(stale, &plan));
        Ok(Ok(Replanned { plan, changed }))
    }

    /// [`Book::replan`] for a correction (Reversal and Replacement): both
    /// members' intents rehearsed again together; a binding is named when it
    /// differs in either member.
    pub fn replan_replacement(
        &mut self,
        stale: &fa_intents::ReplacementPlan,
        capability: &fa_journal::Capability,
    ) -> Outcome<Replanned<fa_intents::ReplacementPlan>> {
        let plan = match self.plan_replacement(
            stale.reversal().intent().clone(),
            stale.replacement().intent().clone(),
            capability,
        )? {
            Ok(plan) => plan,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let reversal = post_plan_changes(stale.reversal(), plan.reversal());
        let replacement = post_plan_changes(stale.replacement(), plan.replacement());
        let changed = named_changes(std::array::from_fn(|i| reversal[i] || replacement[i]));
        Ok(Ok(Replanned { plan, changed }))
    }

    /// [`Book::replan`] for an atomic batch: the same ordered batch
    /// rehearsed again. A batch certificate binds no single period, so
    /// `period` is never named; `entry` is its prepared members' digest.
    pub fn replan_batch(
        &mut self,
        stale: &fa_intents::BatchPlan,
        capability: &fa_journal::Capability,
    ) -> Outcome<Replanned<fa_intents::BatchPlan>> {
        let plan = match self.plan_batch(stale.batch().clone(), capability)? {
            Ok(plan) => plan,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let (a, b) = (stale.certificate(), plan.certificate());
        let changed = named_changes([
            a.snapshot_seq != b.snapshot_seq,
            a.security_policy_epoch != b.security_policy_epoch,
            false,
            (a.principal, a.capability_commitment, a.expires_at)
                != (b.principal, b.capability_commitment, b.expires_at),
            a.prepared_digest != b.prepared_digest,
            a.effects_digest != b.effects_digest,
        ]);
        Ok(Ok(Replanned { plan, changed }))
    }

    /// Rehearse an atomic batch without publishing any member or consuming keys.
    /// Every member runs the posting laws against the earlier members' staged
    /// effects, so an invoice and its application can be reviewed together.
    /// The portable plan binds the complete ordered request, resolved entries,
    /// caller capability and snapshot. Any required approvals must exist first.
    pub fn plan_batch(
        &mut self,
        batch: fa_intents::PostBatch,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_intents::BatchPlan> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.plan_batch_with_history(&purposes, batch, capability)
        ))
    }

    /// Commit an exact reviewed batch and retain its certificate atomically.
    /// Current authority and every member's accounting laws are rechecked;
    /// a stale basis or different native effect refuses the complete batch.
    /// An exact retry verifies and returns the original recorded outcome.
    pub fn commit_batch_plan(
        &mut self,
        plan: fa_intents::BatchPlan,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::BatchPosted> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.commit_batch_plan(&purposes, plan, capability)
        ))
    }

    /// Commit an atomic batch of entries (plan §5.8): all or none, in order,
    /// each member seeing the earlier members' effects, with the batch's
    /// key-derived IntentOutcome. An identical retry returns the recorded
    /// outcome without writing; the same key with different members is an
    /// idempotency conflict.
    pub fn post_batch(
        &mut self,
        batch: fa_intents::PostBatch,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::BatchPosted> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.post_batch(
            &purposes, batch, capability,
        )))
    }

    /// Post with a balancing leg (plan §5.5): leg `leg` moves at most what its
    /// account's limit admits, decided inside the posting transaction; the
    /// request is the entry's identity (`fa post --balancing`).
    pub fn post_balancing(&mut self, req: PostRequest, leg: u16) -> Outcome<fa_journal::Balanced> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.post_balancing(&purposes, req, leg)))
    }

    /// Build the `Open` control proposal for `body` (plan §8.6).
    #[allow(clippy::too_many_arguments)]
    pub fn open_migration_proposal(
        &self,
        principal: VId,
        body: &fa_journal::RunBody,
        citations: Vec<fa_model::EvidenceRef>,
        idempotency_key: &[u8],
        description: Erasable<String>,
    ) -> Result<fa_model::EntryPayload, BookError> {
        with_store!(&self.store, core => core.open_migration_proposal(
            principal, body, citations, idempotency_key, description,
        ))
    }

    /// Open a migration run (plan §8.6): journal its body — the legacy trial
    /// balance as typed lines — and its `Open` record citing the trial
    /// balance document. Chunks then post as `Migration` entries naming the
    /// run and stay invisible until the run is finalized.
    pub fn open_migration_run(
        &mut self,
        body: &fa_journal::RunBody,
        req: fa_journal::RunControlRequest,
    ) -> Outcome<fa_journal::RunControlled> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.open_migration_run(&purposes, body, req)))
    }

    /// Build a native source-binding control for the exact retained package.
    pub fn migration_source_proposal(
        &self,
        principal: VId,
        run: &fa_journal::Run,
        manifest: &fa_model::migration_source::SourceManifest,
        description: Erasable<String>,
    ) -> Result<fa_model::EntryPayload, BookError> {
        with_store!(&self.store, core => core.migration_source_proposal(
            principal, run, manifest, description,
        ))
    }

    /// Bind an empty migration run to all proposals in its retained package.
    /// A later finalization cannot omit a cancelling pair or replace a member.
    pub fn bind_migration_source(
        &mut self,
        manifest: &fa_model::migration_source::SourceManifest,
        package_bytes: &[u8],
        req: fa_journal::RunControlRequest,
    ) -> Outcome<fa_journal::RunControlled> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.bind_migration_source(
            &purposes, manifest, package_bytes, req,
        )))
    }

    /// Return the authenticated source population, or `None` for a legacy
    /// unbound run. Absence never establishes source completeness.
    pub fn migration_source_manifest(
        &self,
        capability: &fa_policy::Capability,
        run: VId,
        known_at: Option<CommitSeq>,
    ) -> Outcome<Option<fa_model::migration_source::SourceManifest>> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let seq = match scope.admit_whole_book(known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.migration_source_manifest(
                &scope.purposes, run, Some(seq),
            ))?,
        ))
    }

    /// Plan a run's `Finalize` (or `Abandon`) against the head: the proposal
    /// whose digest the approvers approve. Its `tie_out_digest` binds the
    /// chunks committed so far.
    pub fn plan_migration_transition(
        &self,
        run: VId,
        control_kind: u8,
        principal: VId,
        idempotency_key: &[u8],
        description: Erasable<String>,
    ) -> Outcome<fa_model::EntryPayload> {
        with_store!(&self.store, core => core.plan_migration_transition(
            &self.purposes(), run, control_kind, principal, idempotency_key, description,
        ))
    }

    /// Finalize or abandon a migration run (one control record).
    pub fn transition_migration_run(
        &mut self,
        req: fa_journal::RunControlRequest,
    ) -> Outcome<fa_journal::RunControlled> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.transition_migration_run(&purposes, req)))
    }

    /// The migration run at `run`, as of `known_at` (head when `None`).
    pub fn migration_run(
        &self,
        run: VId,
        known_at: Option<CommitSeq>,
    ) -> Result<Option<fa_journal::Run>, BookError> {
        with_store!(&self.store, core => core.migration_run(&self.purposes(), run, known_at))
    }

    /// Fold `run`'s chunks as known at `known_at` (head when `None`) against
    /// its declared trial balance lines (plan §8.6).
    pub fn migration_tie_out(
        &self,
        run: &fa_journal::Run,
        known_at: Option<CommitSeq>,
    ) -> Result<fa_journal::TieOut, BookError> {
        with_store!(&self.store, core => core.migration_tie_out(&self.purposes(), run, known_at))
    }

    /// With current whole-book Read authority, replay the accounting history
    /// through `prefix` (head when `None`) into a fresh in-memory scratch
    /// book (plan §15.2). It copies the same objects, byte for byte.
    /// Normally only accounting commits consume
    /// scratch sequences. Prefixes containing native reconciliation claims
    /// preserve their source coordinates with real no-op publications for
    /// omitted maintenance, after verifying the source history. Returns
    /// the scratch book (its database opened with `keys`, sealing with
    /// `entropy`, its checkpoints signed with `keys`' checkpoint key) and
    /// the [`fa_journal::SeqMap`] binding the two histories. External
    /// documents remain in the source's immutable blob store; that store
    /// must remain available for subsequent scratch reads.
    pub fn replay_into_scratch(
        &mut self,
        capability: &fa_policy::Capability,
        prefix: Option<CommitSeq>,
        keys: BookKeys,
        entropy: Entropy,
    ) -> Outcome<(Book, fa_journal::SeqMap)> {
        let admission = with_store!(&self.store, core => {
            core.admit_whole_book_read(&self.purposes(), capability)
        })?;
        if let Err(refusal) = admission {
            return Ok(Err(refusal));
        }
        self.replay_into_scratch_with_mode(
            prefix,
            keys,
            entropy,
            ScratchReplayMode::ProtectedCoordinates,
        )
    }

    fn replay_into_scratch_with_mode(
        &mut self,
        prefix: Option<CommitSeq>,
        keys: BookKeys,
        entropy: Entropy,
        mode: ScratchReplayMode,
    ) -> Outcome<(Book, fa_journal::SeqMap)> {
        let owner_token = keys.owner_token();
        let (scratch_runtime, scratch_root) = Self::runtime_and_root()?;
        let scratch_purposes = PurposeContexts::narrow_runtime_root(&scratch_root);
        let db = scratch_runtime.block_on(async {
            Database::open_memory(&scratch_purposes.commit(), keys.inner.clone()).await
        })?;
        let replayed = match &mut self.store {
            Store::Memory(core) => scratch_runtime
                .block_on(core.replay_into_with_mode(
                    &scratch_purposes,
                    db,
                    &keys,
                    prefix,
                    entropy,
                    mode,
                ))?
                .map(|(copy, map)| (Store::Memory(copy), map)),
            Store::Dir(core) => scratch_runtime
                .block_on(core.replay_into_with_mode(
                    &scratch_purposes,
                    db,
                    &keys,
                    prefix,
                    entropy,
                    mode,
                ))?
                .map(|(copy, map)| (Store::ScratchDir(copy), map)),
            Store::ScratchDir(core) => scratch_runtime
                .block_on(core.replay_into_with_mode(
                    &scratch_purposes,
                    db,
                    &keys,
                    prefix,
                    entropy,
                    mode,
                ))?
                .map(|(copy, map)| (Store::ScratchDir(copy), map)),
        };
        let (store, map) = match replayed {
            Ok(replayed) => replayed,
            Err(r) => return Ok(Err(r)),
        };
        Ok(Ok((
            Book {
                runtime: scratch_runtime,
                root: scratch_root,
                store,
                owner_token,
            },
            map,
        )))
    }

    /// Rehearse the exact draft retained at `known_at` in a separate memory
    /// book. Current whole-book Read authority is required before source
    /// observation. Each intent retains its original planner capability and
    /// approvals; all members publish together only in the returned scratch
    /// book. Neither book's draft is promoted by this review.
    ///
    /// The selected source coordinates are preserved through real scratch
    /// publications, including no-op maintenance placeholders, so sequence
    /// dependent expiry and retained accounting evidence keep their meaning.
    pub fn rehearse_draft_at(
        &mut self,
        principal: VId,
        capability: &fa_journal::Capability,
        name: &str,
        known_at: CommitSeq,
    ) -> Outcome<(Book, fa_journal::DraftRehearsal)> {
        if let Err(refusal) = self.read_scope(principal, capability)? {
            return Ok(Err(refusal));
        }
        if let Err(denial) = fa_policy::reach(
            capability,
            &fa_policy::Reach {
                branch: Some(fa_model::Id128::TRUNK),
                observes: fa_policy::Observes::At(known_at),
                periods: None,
                through: None,
                accounts: None,
            },
            None,
        ) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        let keys = BookKeys::generate(&Entropy::production())?;
        let owner_token = keys.owner_token();
        let (scratch_runtime, scratch_root) = Self::runtime_and_root()?;
        let scratch_purposes = PurposeContexts::narrow_runtime_root(&scratch_root);
        let target = scratch_runtime.block_on(async {
            Database::open_memory(&scratch_purposes.commit(), keys.inner.clone()).await
        })?;
        let request = fa_journal::DraftRehearsalRequest {
            name: name.to_string(),
            known_at,
        };
        let entropy = Entropy::production();
        let rehearsed = match &mut self.store {
            Store::Memory(core) => scratch_runtime
                .block_on(core.rehearse_draft_into(
                    &scratch_purposes,
                    target,
                    &keys,
                    capability,
                    request,
                    entropy,
                ))?
                .map(|(copy, rehearsal)| (Store::Memory(copy), rehearsal)),
            Store::Dir(core) => scratch_runtime
                .block_on(core.rehearse_draft_into(
                    &scratch_purposes,
                    target,
                    &keys,
                    capability,
                    request,
                    entropy,
                ))?
                .map(|(copy, rehearsal)| (Store::ScratchDir(copy), rehearsal)),
            Store::ScratchDir(core) => scratch_runtime
                .block_on(core.rehearse_draft_into(
                    &scratch_purposes,
                    target,
                    &keys,
                    capability,
                    request,
                    entropy,
                ))?
                .map(|(copy, rehearsal)| (Store::ScratchDir(copy), rehearsal)),
        };
        let (store, rehearsal) = match rehearsed {
            Ok(rehearsed) => rehearsed,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok((
            Book {
                runtime: scratch_runtime,
                root: scratch_root,
                store,
                owner_token,
            },
            rehearsal,
        )))
    }

    /// Rehearse a close graph's monetary effects in one owned scratch book.
    /// Original-source current authority is admitted before allocation or
    /// observation and never replaced by the historical scratch policy.
    pub(crate) fn rehearse_close_effects_at(
        &mut self,
        principal: VId,
        capability: &fa_journal::Capability,
        names: Vec<String>,
        known_at: CommitSeq,
        recurring: Option<fa_journal::draft::ReviewedRecurringTask<'_>>,
    ) -> Outcome<(Book, fa_journal::draft::CloseEffectsRehearsal)> {
        if let Err(refusal) = self.read_scope(principal, capability)? {
            return Ok(Err(refusal));
        }
        if let Err(denial) = fa_policy::reach(
            capability,
            &fa_policy::Reach {
                branch: Some(fa_model::Id128::TRUNK),
                observes: fa_policy::Observes::At(known_at),
                periods: None,
                through: None,
                accounts: None,
            },
            None,
        ) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        let keys = BookKeys::generate(&Entropy::production())?;
        let owner_token = keys.owner_token();
        let (scratch_runtime, scratch_root) = Self::runtime_and_root()?;
        let scratch_purposes = PurposeContexts::narrow_runtime_root(&scratch_root);
        let target = scratch_runtime.block_on(async {
            Database::open_memory(&scratch_purposes.commit(), keys.inner.clone()).await
        })?;
        let request = fa_journal::draft::DraftSequenceRehearsalRequest { names, known_at };
        let entropy = Entropy::production();
        let rehearsed = match &mut self.store {
            Store::Memory(core) => scratch_runtime
                .block_on(core.rehearse_close_effects_into(
                    &scratch_purposes,
                    target,
                    &keys,
                    capability,
                    request,
                    entropy,
                    recurring,
                ))?
                .map(|(copy, rehearsal)| (Store::Memory(copy), rehearsal)),
            Store::Dir(core) => scratch_runtime
                .block_on(core.rehearse_close_effects_into(
                    &scratch_purposes,
                    target,
                    &keys,
                    capability,
                    request,
                    entropy,
                    recurring,
                ))?
                .map(|(copy, rehearsal)| (Store::ScratchDir(copy), rehearsal)),
            Store::ScratchDir(core) => scratch_runtime
                .block_on(core.rehearse_close_effects_into(
                    &scratch_purposes,
                    target,
                    &keys,
                    capability,
                    request,
                    entropy,
                    recurring,
                ))?
                .map(|(copy, rehearsal)| (Store::ScratchDir(copy), rehearsal)),
        };
        let (store, rehearsal) = match rehearsed {
            Ok(rehearsed) => rehearsed,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok((
            Book {
                runtime: scratch_runtime,
                root: scratch_root,
                store,
                owner_token,
            },
            rehearsal,
        )))
    }

    /// A scenario's materialization in a fresh memory book with its own keys
    /// and runtime, as a draft rehearsal is: the native factory replays this
    /// book at `fork_at` and posts `requests` in order (plan §15.2).
    pub(crate) fn materialize_scenario_scratch(
        &mut self,
        fork_at: CommitSeq,
        coordinates: fa_journal::scenario::Coordinates,
        requests: Vec<fa_journal::PostRequest>,
    ) -> Result<Result<ScenarioScratch, fa_journal::scenario::MaterializeRefusal>, BookError> {
        let keys = BookKeys::generate(&Entropy::production())?;
        let owner_token = keys.owner_token();
        let (scratch_runtime, scratch_root) = Self::runtime_and_root()?;
        let scratch_purposes = PurposeContexts::narrow_runtime_root(&scratch_root);
        let target = scratch_runtime.block_on(async {
            Database::open_memory(&scratch_purposes.commit(), keys.inner.clone()).await
        })?;
        let entropy = Entropy::production();
        let materialized = match &mut self.store {
            Store::Memory(core) => scratch_runtime
                .block_on(core.materialize_scenario_into(
                    &scratch_purposes,
                    target,
                    &keys,
                    fork_at,
                    coordinates,
                    requests,
                    entropy,
                ))?
                .map(|(copy, map, entries)| (Store::Memory(copy), map, entries)),
            Store::Dir(core) => scratch_runtime
                .block_on(core.materialize_scenario_into(
                    &scratch_purposes,
                    target,
                    &keys,
                    fork_at,
                    coordinates,
                    requests,
                    entropy,
                ))?
                .map(|(copy, map, entries)| (Store::ScratchDir(copy), map, entries)),
            Store::ScratchDir(core) => scratch_runtime
                .block_on(core.materialize_scenario_into(
                    &scratch_purposes,
                    target,
                    &keys,
                    fork_at,
                    coordinates,
                    requests,
                    entropy,
                ))?
                .map(|(copy, map, entries)| (Store::ScratchDir(copy), map, entries)),
        };
        let (store, map, entries) = match materialized {
            Ok(materialized) => materialized,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok((
            Book {
                runtime: scratch_runtime,
                root: scratch_root,
                store,
                owner_token,
            },
            map,
            entries,
        )))
    }

    /// With current whole-book Read authority on the source, verify
    /// `scratch` against the [`fa_journal::SeqMap`] of its replay from this book.
    pub fn verify_replay(
        &self,
        capability: &fa_policy::Capability,
        scratch: &Book,
        map: &fa_journal::SeqMap,
    ) -> Outcome<fa_registers::replay::ReplayVerification> {
        with_store!(&self.store, source => with_store!(&scratch.store, copy => {
            source.verify_replay(&self.purposes(), capability, copy, map)
        }))
    }

    /// Record a document (plan §9.1): content-addressed; the same bytes of
    /// the same kind are the recorded outcome. A document past the inline
    /// bound (`fa_journal::evidence::inline_document_bound`: what one
    /// substrate row holds, at most `evidence_policy.toml
    /// max_document_bytes`) keeps its bytes in the book's blob store, its
    /// commitment inline.
    pub fn add_document(
        &mut self,
        doc: &fa_journal::Document,
    ) -> Outcome<fa_journal::DocumentAdded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.add_document(&purposes, doc)))
    }

    /// Supply evidence under the calling session's capability. The kernel
    /// derives the uploader and provenance grade and checks current authority
    /// before observing an existing document or publishing its custody receipt.
    /// Inline and large documents use this book's configured storage, never
    /// the trusted owner intake path. A retry preserves the original provenance.
    /// Hosts bind the capability; this method does not authenticate a transport
    /// or grant an Agent monetary posting authority on trunk.
    pub fn upload_document(
        &mut self,
        capability: &fa_journal::Capability,
        request: fa_journal::UploadRequest,
    ) -> Outcome<fa_journal::DocumentAdded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.upload_document(
            &purposes, capability, request,
        )))
    }

    /// Upload canonical Rate evidence under the authenticated holder's
    /// existing upload policy. Source and retrieval metadata are assertions
    /// by that uploader; the rate receives no implied provider provenance.
    pub fn upload_fx_rate(
        &mut self,
        capability: &fa_journal::Capability,
        rate: &crate::FxRateDocument,
    ) -> Outcome<fa_journal::DocumentAdded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.upload_fx_rate(
            &purposes, capability, rate,
        )))
    }

    /// Value a proposal from retained Rate evidence without publishing.
    /// The ordinary post/plan path independently verifies these base amounts.
    pub fn value_fx_proposal(
        &mut self,
        capability: &fa_journal::Capability,
        proposal: fa_model::EntryPayload,
        law: crate::FxLawId,
        rate_oids: &[fa_model::Oid],
    ) -> Outcome<fa_model::EntryPayload> {
        let purposes = self.purposes();
        let arithmetic = self.root.restrict::<asupersync::cx::cap::None>();
        let mut budget = fa_money::rate::ArithmeticBudget::new(
            &arithmetic,
            fa_money::rate::BudgetLimits::uniform(1_000_000, 0),
            4096,
        );
        with_store!(&mut self.store, core => self.runtime.block_on(core.value_fx_proposal(
            &purposes, capability, proposal, law, rate_oids, &mut budget,
        )))
    }

    /// Derive an FX proposal for the holder's own open draft without granting
    /// document or balance reads. Every generated effect is admitted before
    /// return and independently validated when the intent enters the draft.
    pub fn value_fx_proposal_in_draft(
        &mut self,
        capability: &fa_journal::Capability,
        name: &str,
        proposal: fa_model::EntryPayload,
        law: crate::FxLawId,
        rate_oids: &[fa_model::Oid],
    ) -> Outcome<fa_model::EntryPayload> {
        let purposes = self.purposes();
        let arithmetic = self.root.restrict::<asupersync::cx::cap::None>();
        let mut budget = fa_money::rate::ArithmeticBudget::new(
            &arithmetic,
            fa_money::rate::BudgetLimits::uniform(1_000_000, 0),
            4096,
        );
        with_store!(&mut self.store, core => self.runtime.block_on(core.value_fx_proposal_in_draft(
            &purposes, capability, name, proposal, law, rate_oids, &mut budget,
        )))
    }

    /// Derive a named proportional hold resolution without publication.
    /// Current authority is checked before reading the immutable book spec;
    /// journal admission later authenticates the hold and recomputes every
    /// native amount, including holds staged earlier in the same batch.
    pub fn prepare_proportional_post(
        &self,
        capability: &fa_journal::Capability,
        hold: &fa_model::EntryPayload,
        law_name: &str,
        rate_text: &str,
    ) -> Outcome<fa_journal::PreparedProportionalPost> {
        if let Err(denial) = fa_policy::require(
            capability,
            fa_policy::Op::Post,
            "preparing a proportional hold resolution",
        ) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        if let Err(refusal) = self.admit_current(capability)? {
            return Ok(Err(refusal));
        }
        let Some(law) = fa_money::proportional_post::ProportionalPostLaw::from_name(law_name)
        else {
            return Ok(Err(fa_journal::proportional::refusal(
                "unknown proportional-post law; name BalancedLargestRemainder",
            )));
        };
        let arithmetic = self.root.restrict::<asupersync::cx::cap::None>();
        let mut budget = fa_money::ArithmeticBudget::new(
            &arithmetic,
            fa_money::BudgetLimits::uniform(10_000_000, 0),
            fa_money::proportional_post::MAX_PROPORTIONAL_POST_RATE_BYTES,
        );
        let rate = if let Some((numerator, denominator)) = rate_text.split_once('/') {
            fa_money::Rate::from_ratio(&mut budget, numerator.trim(), denominator.trim())
        } else {
            fa_money::Rate::from_decimal(&mut budget, rate_text)
        };
        let rate = match rate {
            Ok(rate) => rate,
            Err(error) => return Ok(Err(fa_journal::proportional::refusal(error))),
        };
        let spec = self.spec()?;
        Ok(fa_journal::prepare_proportional_post(
            &mut budget,
            &spec,
            &self.context().units,
            hold,
            law,
            &rate,
        ))
    }

    /// Decode the named proportional basis of a caller-owned proposal for
    /// review. This is bounded pure arithmetic, performs no storage reads,
    /// and does not authenticate the proposal or grant posting authority.
    pub fn proportional_post_basis(
        &self,
        proposal: &fa_model::EntryPayload,
    ) -> Result<
        Option<(
            fa_money::proportional_post::ProportionalPostLaw,
            fa_money::Rate,
        )>,
        fa_journal::Refusal,
    > {
        let Some((_, bytes)) = proposal
            .extensions
            .iter()
            .find(|(tag, _)| *tag == fa_model::entry::PROPORTIONAL_POST_EXTENSION)
        else {
            return Ok(None);
        };
        let basis = fa_model::ProportionalPostBasis::decode(bytes)
            .map_err(fa_journal::proportional::refusal)?;
        let arithmetic = self.root.restrict::<asupersync::cx::cap::None>();
        let mut budget = fa_money::ArithmeticBudget::new(
            &arithmetic,
            fa_money::BudgetLimits::uniform(10_000_000, 0),
            fa_money::proportional_post::MAX_PROPORTIONAL_POST_RATE_BYTES,
        );
        let rate = fa_money::Rate::decode(&mut budget, &basis.rate_bytes)
            .map_err(fa_journal::proportional::refusal)?;
        Ok(Some((basis.law, rate)))
    }

    /// Derive exact lot quantity and cost relief under the account's journaled
    /// policy. The proposal uses the ordinary plan/commit protocol and keeps its
    /// observed basis; later source changes require a new preparation.
    pub fn prepare_lot_disposal(
        &mut self,
        capability: &fa_policy::Capability,
        request: &crate::LotDisposalPostRequest,
        template: fa_model::EntryPayload,
    ) -> Outcome<crate::PreparedLotDisposal> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.prepare_lot_disposal(&purposes, capability, request, template)
        ))
    }

    /// Derive a reviewed disposal for the explicitly confined draft owner.
    /// The source population remains internal to the disposal law; callers
    /// receive only the existing reviewed quantity, cost and applications.
    pub fn prepare_lot_disposal_in_draft(
        &mut self,
        capability: &fa_policy::Capability,
        name: &str,
        request: &crate::LotDisposalPostRequest,
        template: fa_model::EntryPayload,
    ) -> Outcome<crate::PreparedLotDisposal> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.prepare_lot_disposal_in_draft(&purposes, capability, name, request, template)
        ))
    }

    /// Prepare an owned-draft disposal from acquisition VID/ordinal selectors.
    /// Target digests are resolved internally under current Post admission;
    /// the caller receives only the ordinary derived, reviewed proposal.
    pub fn prepare_lot_disposal_targets_in_draft(
        &mut self,
        capability: &fa_policy::Capability,
        name: &str,
        request: &crate::LotDisposalPostRequest,
        targets: &[(VId, u16)],
        template: fa_model::EntryPayload,
    ) -> Outcome<crate::PreparedLotDisposal> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.prepare_lot_disposal_targets_in_draft(
                &purposes, capability, name, request, targets, template
            )
        ))
    }

    /// Derive atomic COGS / inventory quantity and capitalized-cost relief onto
    /// a sales-invoice template carrying revenue / receivable legs (`fa-txgy.5`).
    pub fn prepare_invoice_with_lot_relief(
        &mut self,
        capability: &fa_policy::Capability,
        request: &crate::LotDisposalPostRequest,
        template: fa_model::EntryPayload,
    ) -> Outcome<crate::PreparedLotDisposal> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.prepare_invoice_with_lot_relief(&purposes, capability, request, template)
        ))
    }

    /// Derive atomic sales-invoice COGS relief for the holder's own open draft.
    pub fn prepare_invoice_with_lot_relief_in_draft(
        &mut self,
        capability: &fa_policy::Capability,
        name: &str,
        request: &crate::LotDisposalPostRequest,
        template: fa_model::EntryPayload,
    ) -> Outcome<crate::PreparedLotDisposal> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.prepare_invoice_with_lot_relief_in_draft(
                &purposes, capability, name, request, template
            )
        ))
    }

    /// Derive SpecificId sales-invoice COGS relief from explicit `(vid, ordinal)`
    /// targets inside the holder's own open draft.
    pub fn prepare_invoice_with_lot_relief_targets_in_draft(
        &mut self,
        capability: &fa_policy::Capability,
        name: &str,
        request: &crate::LotDisposalPostRequest,
        targets: &[(VId, u16)],
        template: fa_model::EntryPayload,
    ) -> Outcome<crate::PreparedLotDisposal> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.prepare_invoice_with_lot_relief_targets_in_draft(
                &purposes, capability, name, request, targets, template
            )
        ))
    }

    /// Register immutable source-bound straight-line asset cost terms.
    pub fn create_asset_schedule(
        &mut self,
        request: crate::AssetScheduleRequest,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::AssetScheduleRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.create_asset_schedule(&purposes, request, capability)
        ))
    }

    /// Commit the exact retained schedule review with current approvals.
    pub fn create_asset_schedule_proposal(
        &mut self,
        proposal: fa_model::EntryPayload,
        approvals: Vec<fa_model::ApprovalRef>,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::AssetScheduleRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.create_asset_schedule_proposal(&purposes, proposal, approvals, capability)
        ))
    }

    pub fn asset_schedules(
        &mut self,
        known_at: Option<fgdb_types::CommitSeq>,
        capability: &fa_policy::Capability,
    ) -> Outcome<Vec<crate::StoredAssetSchedule>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.asset_schedules(&purposes, known_at, capability)
        ))
    }

    /// Read the native asset register at one recorded prefix. This includes
    /// every effect recorded there and is not an effective-as-of statement.
    pub fn asset_register(
        &mut self,
        known_at: Option<fgdb_types::CommitSeq>,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::AssetRegister> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.asset_register(&purposes, known_at, capability)
        ))
    }

    /// Discover the native asset charges for a period at a fixed prefix.
    pub fn period_asset_charges(
        &mut self,
        period: &str,
        known_at: CommitSeq,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::PeriodAssetCharges> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.period_asset_charges(&purposes, period, known_at, capability)
        ))
    }

    /// Compute a finite cumulative charge from immutable acquisition history.
    pub fn prepare_asset_charge(
        &mut self,
        capability: &fa_policy::Capability,
        request: &crate::AssetChargeRequest,
        template: &fa_model::EntryPayload,
    ) -> Outcome<crate::PreparedAssetCharge> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.prepare_asset_charge(&purposes, capability, request, template)
        ))
    }

    /// Install or change an account's journaled lot law. Changes require the
    /// policy's independent approvals over the exact reviewed proposal.
    pub fn set_lot_policy(
        &mut self,
        request: crate::LotPolicyRequest,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::LotPolicyRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.set_lot_policy(&purposes, request, capability)
        ))
    }

    /// Publish an unchanged lot-policy review under the caller's authority.
    pub fn set_lot_policy_proposal(
        &mut self,
        proposal: fa_model::EntryPayload,
        approvals: Vec<fa_model::ApprovalRef>,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::LotPolicyRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.set_lot_policy_proposal(&purposes, proposal, approvals, capability)
        ))
    }

    /// Select the lot policy at an explicit recorded coordinate under current
    /// read authority, retaining the immutable policy control's full identity.
    pub fn lot_policy_at(
        &mut self,
        account: fgdb_types::VId,
        known_at: Option<fgdb_types::CommitSeq>,
        capability: &fa_policy::Capability,
    ) -> Outcome<Option<crate::StoredLotPolicy>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.lot_policy_at(&purposes, account, known_at, capability)
        ))
    }

    /// Derive a single foreign open item's exact remaining carrying basis,
    /// producing an ordinary proposal for the existing plan/commit protocol.
    pub fn prepare_fx_settlement(
        &mut self,
        capability: &fa_journal::Capability,
        request: &crate::FxSettlementRequest,
        template: fa_model::EntryPayload,
    ) -> Outcome<crate::PreparedFxSettlement> {
        let purposes = self.purposes();
        let arithmetic = self.root.restrict::<asupersync::cx::cap::None>();
        let mut budget = fa_money::rate::ArithmeticBudget::new(
            &arithmetic,
            fa_money::rate::BudgetLimits::uniform(1_000_000, 0),
            4096,
        );
        with_store!(&mut self.store, core => self.runtime.block_on(core.prepare_fx_settlement(
            &purposes, capability, request, template, &mut budget,
        )))
    }

    /// Prepare distinct foreign items as one entry under one retained rate.
    pub fn prepare_fx_settlement_group(
        &mut self,
        capability: &fa_journal::Capability,
        requests: &[crate::FxSettlementRequest],
        template: fa_model::EntryPayload,
    ) -> Outcome<crate::PreparedFxSettlementGroup> {
        let purposes = self.purposes();
        let arithmetic = self.root.restrict::<asupersync::cx::cap::None>();
        let mut budget = fa_money::rate::ArithmeticBudget::new(
            &arithmetic,
            fa_money::rate::BudgetLimits::uniform(1_000_000, 0),
            4096,
        );
        with_store!(&mut self.store, core => self.runtime.block_on(core.prepare_fx_settlement_group(
            &purposes, capability, requests, template, &mut budget,
        )))
    }

    /// Derive only the admitted effects of one foreign settlement for the
    /// holder's own open draft, without disclosing the source's open balances.
    pub fn prepare_fx_settlement_in_draft(
        &mut self,
        capability: &fa_journal::Capability,
        name: &str,
        request: &crate::FxSettlementRequest,
        template: fa_model::EntryPayload,
    ) -> Outcome<fa_model::EntryPayload> {
        let purposes = self.purposes();
        let arithmetic = self.root.restrict::<asupersync::cx::cap::None>();
        let mut budget = fa_money::rate::ArithmeticBudget::new(
            &arithmetic,
            fa_money::rate::BudgetLimits::uniform(1_000_000, 0),
            4096,
        );
        with_store!(&mut self.store, core => self.runtime.block_on(core.prepare_fx_settlement_in_draft(
            &purposes, capability, name, request, template, &mut budget,
        )))
    }

    /// Derive one complete foreign-settlement group under the explicitly
    /// confined draft capability; ordinary Read authority is not widened.
    pub fn prepare_fx_settlement_group_in_draft(
        &mut self,
        capability: &fa_journal::Capability,
        name: &str,
        requests: &[crate::FxSettlementRequest],
        template: fa_model::EntryPayload,
    ) -> Outcome<fa_model::EntryPayload> {
        let purposes = self.purposes();
        let arithmetic = self.root.restrict::<asupersync::cx::cap::None>();
        let mut budget = fa_money::rate::ArithmeticBudget::new(
            &arithmetic,
            fa_money::rate::BudgetLimits::uniform(1_000_000, 0),
            4096,
        );
        with_store!(&mut self.store, core => self.runtime.block_on(core.prepare_fx_settlement_group_in_draft(
            &purposes, capability, name, requests, template, &mut budget,
        )))
    }

    /// Derive one foreign settlement with explicit base-currency differences,
    /// producing an ordinary proposal for the existing plan/commit protocol.
    pub fn prepare_fx_settlement_with_differences(
        &mut self,
        capability: &fa_journal::Capability,
        request: &crate::FxSettlementWithDifferencesRequest,
        template: fa_model::EntryPayload,
    ) -> Outcome<crate::PreparedFxSettlement> {
        let purposes = self.purposes();
        let arithmetic = self.root.restrict::<asupersync::cx::cap::None>();
        let mut budget = fa_money::rate::ArithmeticBudget::new(
            &arithmetic,
            fa_money::rate::BudgetLimits::uniform(1_000_000, 0),
            4096,
        );
        with_store!(&mut self.store, core => self.runtime.block_on(core.prepare_fx_settlement_with_differences(
            &purposes, capability, request, template, &mut budget,
        )))
    }

    /// Prepare distinct foreign items and their explicit differences under one rate.
    pub fn prepare_fx_settlement_group_with_differences(
        &mut self,
        capability: &fa_journal::Capability,
        requests: &[crate::FxSettlementWithDifferencesRequest],
        template: fa_model::EntryPayload,
    ) -> Outcome<crate::PreparedFxSettlementGroup> {
        let purposes = self.purposes();
        let arithmetic = self.root.restrict::<asupersync::cx::cap::None>();
        let mut budget = fa_money::rate::ArithmeticBudget::new(
            &arithmetic,
            fa_money::rate::BudgetLimits::uniform(1_000_000, 0),
            4096,
        );
        with_store!(&mut self.store, core => self.runtime.block_on(core.prepare_fx_settlement_group_with_differences(
            &purposes, capability, requests, template, &mut budget,
        )))
    }

    /// Derive explicit settlement differences and carrying effects for the
    /// holder's own open draft, without disclosing the source's open balances.
    pub fn prepare_fx_settlement_with_differences_in_draft(
        &mut self,
        capability: &fa_journal::Capability,
        name: &str,
        request: &crate::FxSettlementWithDifferencesRequest,
        template: fa_model::EntryPayload,
    ) -> Outcome<fa_model::EntryPayload> {
        let purposes = self.purposes();
        let arithmetic = self.root.restrict::<asupersync::cx::cap::None>();
        let mut budget = fa_money::rate::ArithmeticBudget::new(
            &arithmetic,
            fa_money::rate::BudgetLimits::uniform(1_000_000, 0),
            4096,
        );
        with_store!(&mut self.store, core => self.runtime.block_on(core.prepare_fx_settlement_with_differences_in_draft(
            &purposes, capability, name, request, template, &mut budget,
        )))
    }

    /// Derive a complete settlement group with explicit differences under the
    /// confined draft capability; ordinary Read authority is not widened.
    pub fn prepare_fx_settlement_group_with_differences_in_draft(
        &mut self,
        capability: &fa_journal::Capability,
        name: &str,
        requests: &[crate::FxSettlementWithDifferencesRequest],
        template: fa_model::EntryPayload,
    ) -> Outcome<fa_model::EntryPayload> {
        let purposes = self.purposes();
        let arithmetic = self.root.restrict::<asupersync::cx::cap::None>();
        let mut budget = fa_money::rate::ArithmeticBudget::new(
            &arithmetic,
            fa_money::rate::BudgetLimits::uniform(1_000_000, 0),
            4096,
        );
        with_store!(&mut self.store, core => self.runtime.block_on(core.prepare_fx_settlement_group_with_differences_in_draft(
            &purposes, capability, name, requests, template, &mut budget,
        )))
    }

    /// Derive the duty-bearing customs valuation basis in functional currency
    /// from a retained official Rate document (`fa-txgy.4`). Never posts or
    /// sets book carrying value.
    pub fn derive_customs_basis(
        &mut self,
        capability: &fa_journal::Capability,
        foreign_invoice: fa_money::Amount,
        customs_rate_oid: fa_model::Oid,
    ) -> Outcome<crate::CustomsBasis> {
        let purposes = self.purposes();
        let arithmetic = self.root.restrict::<asupersync::cx::cap::None>();
        let mut budget = fa_money::rate::ArithmeticBudget::new(
            &arithmetic,
            fa_money::rate::BudgetLimits::uniform(1_000_000, 0),
            4096,
        );
        with_store!(&mut self.store, core => self.runtime.block_on(core.derive_customs_basis(
            &purposes, capability, foreign_invoice, customs_rate_oid, &mut budget,
        )))
    }

    /// Plan an advance payment on a foreign-currency purchase from the payment
    /// date's retained `SpotClose` Rate document (`fa-txgy.4`).
    pub fn plan_foreign_prepayment(
        &mut self,
        capability: &fa_journal::Capability,
        template: fa_model::EntryPayload,
        request: &crate::ForeignPrepaymentRequest,
        prepay_rate_oid: fa_model::Oid,
    ) -> Outcome<crate::PlannedForeignPrepayment> {
        let purposes = self.purposes();
        let arithmetic = self.root.restrict::<asupersync::cx::cap::None>();
        let mut budget = fa_money::rate::ArithmeticBudget::new(
            &arithmetic,
            fa_money::rate::BudgetLimits::uniform(1_000_000, 0),
            4096,
        );
        with_store!(&mut self.store, core => self.runtime.block_on(core.plan_foreign_prepayment(
            &purposes, capability, template, request, prepay_rate_oid, &mut budget,
        )))
    }

    /// Plan a foreign-currency purchase prepayment inside the holder's own
    /// confined draft without requiring whole-book Read authority (`fa-txgy.4` /
    /// `fa-txgy.7`).
    pub fn plan_foreign_prepayment_in_draft(
        &mut self,
        capability: &fa_journal::Capability,
        name: &str,
        template: fa_model::EntryPayload,
        request: &crate::ForeignPrepaymentRequest,
        prepay_rate_oid: fa_model::Oid,
    ) -> Outcome<crate::PlannedForeignPrepayment> {
        let purposes = self.purposes();
        let arithmetic = self.root.restrict::<asupersync::cx::cap::None>();
        let mut budget = fa_money::rate::ArithmeticBudget::new(
            &arithmetic,
            fa_money::rate::BudgetLimits::uniform(1_000_000, 0),
            4096,
        );
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.plan_foreign_prepayment_in_draft(
                &purposes, capability, name, template, request, prepay_rate_oid, &mut budget,
            )
        ))
    }

    /// Plan a foreign-currency purchase recognition entry (unpaid, partially
    /// prepaid, or fully prepaid) under ASC 830-20 (`fa-txgy.4`).
    pub fn plan_foreign_purchase_recognition(
        &mut self,
        capability: &fa_journal::Capability,
        template: fa_model::EntryPayload,
        request: &crate::ForeignPurchaseRecognitionRequest,
        recognition_rate_oid: Option<fa_model::Oid>,
    ) -> Outcome<crate::PlannedForeignPurchase> {
        let purposes = self.purposes();
        let arithmetic = self.root.restrict::<asupersync::cx::cap::None>();
        let mut budget = fa_money::rate::ArithmeticBudget::new(
            &arithmetic,
            fa_money::rate::BudgetLimits::uniform(1_000_000, 0),
            4096,
        );
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.plan_foreign_purchase_recognition(
                &purposes, capability, template, request, recognition_rate_oid, &mut budget,
            )
        ))
    }

    /// Plan a foreign-currency purchase recognition entry inside the holder's
    /// own confined draft without requiring whole-book Read authority
    /// (`fa-txgy.4` / `fa-txgy.7`).
    pub fn plan_foreign_purchase_recognition_in_draft(
        &mut self,
        capability: &fa_journal::Capability,
        name: &str,
        template: fa_model::EntryPayload,
        request: &crate::ForeignPurchaseRecognitionRequest,
        recognition_rate_oid: Option<fa_model::Oid>,
    ) -> Outcome<crate::PlannedForeignPurchase> {
        let purposes = self.purposes();
        let arithmetic = self.root.restrict::<asupersync::cx::cap::None>();
        let mut budget = fa_money::rate::ArithmeticBudget::new(
            &arithmetic,
            fa_money::rate::BudgetLimits::uniform(1_000_000, 0),
            4096,
        );
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.plan_foreign_purchase_recognition_in_draft(
                &purposes, capability, name, template, request, recognition_rate_oid, &mut budget,
            )
        ))
    }

    /// Exact functional-currency period activity at a retained journal prefix.
    /// Pending holds stay separate. This is not cumulative stock or a certificate.
    pub fn functional_period_activity(
        &mut self,
        capability: &fa_journal::Capability,
        period_code: &str,
        known_at: Option<CommitSeq>,
    ) -> Outcome<fa_registers::FunctionalFold> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.functional_period_activity(
            &purposes, capability, period_code, known_at,
        )))
    }

    /// Cumulative functional-currency stock through `effective_through` at
    /// one retained prefix, with outstanding pending holds kept separate.
    pub fn functional_balance_as_of(
        &mut self,
        capability: &fa_journal::Capability,
        effective_through: DateDay,
        known_at: Option<CommitSeq>,
    ) -> Outcome<fa_registers::FunctionalStockFold> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.functional_balance_as_of(
            &purposes, capability, effective_through, known_at,
        )))
    }

    /// Functional-currency trial balance with its historical account metadata.
    /// Select one period's activity, stock through one period end, or a civil date.
    pub fn functional_trial_balance(
        &mut self,
        capability: &fa_journal::Capability,
        selection: crate::TrialBalanceSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::FunctionalTrialBalance> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.functional_trial_balance(
            &purposes, capability, selection, known_at,
        )))
    }

    /// Certify exact retained functional valuations, original Rate evidence and
    /// the selected journal prefix under current whole-book Read and Produce.
    pub fn certify_functional_trial_balance(
        &mut self,
        capability: &fa_journal::Capability,
        selection: crate::TrialBalanceSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::CertifiedReport> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.certify_functional_trial_balance(
            &purposes, capability, selection, known_at,
        )))
    }

    /// Certify a functional trial balance at an instant resolved by retained
    /// TimeEvidence; the certificate keeps the original tick brackets.
    pub fn certify_functional_trial_balance_at_instant(
        &mut self,
        capability: &fa_journal::Capability,
        selection: crate::TrialBalanceSelection,
        requested_utc_ns: u64,
    ) -> Outcome<crate::CertifiedReport> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.certify_functional_trial_balance_at_instant(
            &purposes, capability, selection, requested_utc_ns,
        )))
    }

    /// Functional carrying values for one historical dimension subtree,
    /// preserving the original entity cells and pending column.
    pub fn functional_dimension_trial_balance(
        &mut self,
        capability: &fa_journal::Capability,
        selection: crate::TrialBalanceSelection,
        known_at: Option<CommitSeq>,
        dimension: &str,
        value: &str,
    ) -> Outcome<crate::FunctionalDimensionTrialBalance> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.functional_dimension_trial_balance(
            &purposes, capability, selection, known_at, dimension, value,
        )))
    }

    /// Certify exact functional values and the historical dimension hierarchy.
    pub fn certify_functional_dimension_trial_balance(
        &mut self,
        capability: &fa_journal::Capability,
        selection: crate::TrialBalanceSelection,
        known_at: Option<CommitSeq>,
        dimension: &str,
        value: &str,
    ) -> Outcome<crate::CertifiedReport> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.certify_functional_dimension_trial_balance(
            &purposes, capability, selection, known_at, dimension, value,
        )))
    }

    /// Certify a functional dimension report at retained TimeEvidence brackets.
    pub fn certify_functional_dimension_trial_balance_at_instant(
        &mut self,
        capability: &fa_journal::Capability,
        selection: crate::TrialBalanceSelection,
        requested_utc_ns: u64,
        dimension: &str,
        value: &str,
    ) -> Outcome<crate::CertifiedReport> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.certify_functional_dimension_trial_balance_at_instant(
            &purposes, capability, selection, requested_utc_ns, dimension, value,
        )))
    }

    /// Record an import run (plan §9.3): the batch's documents and their
    /// receipts, and the run's `ImportControl` receipt, in one commit.
    /// `description` is sealed under the book key with fresh entropy.
    #[allow(clippy::too_many_arguments)]
    pub fn import_run(
        &mut self,
        capability: &fa_journal::Capability,
        source: fa_model::IntakeSource,
        idempotency_key: &[u8],
        effective_date: DateDay,
        description: &str,
        documents: Vec<fa_journal::Document>,
    ) -> Outcome<fa_journal::ImportRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.import_run(
            &purposes, capability, source, idempotency_key, effective_date, description, documents,
        )))
    }

    /// Resolve one registered bank instrument under current intake authority
    /// before opening the caller's source.
    pub fn bank_import_target(
        &mut self,
        capability: &fa_journal::Capability,
        code: &str,
    ) -> Outcome<crate::bank::BankImportTarget> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.bank_import_target(
            &purposes, capability, code,
        )))
    }

    /// Import with the instrument's current, unique account and currency.
    pub fn import_bank_statement_for_instrument(
        &mut self,
        capability: &fa_journal::Capability,
        code: &str,
        request: crate::bank::BankImportRequest,
        layout: Option<crate::bank::BankCsvLayout>,
    ) -> Outcome<crate::bank::BankImportRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.import_bank_statement_for_instrument(
            &purposes, capability, code, request, layout,
        )))
    }

    /// Retain one internally balanced bank statement, its canonical parsed
    /// lines and the parser/account manifest in one atomic Docket import.
    /// Current read, post and reconcile authority are required; an exact
    /// repeat returns the original receipt without another publication.
    pub fn import_bank_statement(
        &mut self,
        capability: &fa_journal::Capability,
        request: crate::bank::BankImportRequest,
    ) -> Outcome<crate::bank::BankImportRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.import_bank_statement(
            &purposes, capability, request,
        )))
    }

    /// Import exact original bank CSV bytes using a retained explicit layout.
    pub fn import_bank_statement_with_layout(
        &mut self,
        capability: &fa_journal::Capability,
        request: crate::bank::BankImportRequest,
        layout: crate::bank::BankCsvLayout,
    ) -> Outcome<crate::bank::BankImportRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.import_bank_statement_with_layout(
            &purposes,
            capability,
            request,
            layout,
        )))
    }

    /// Reconstruct open AR through the fiscal cutoff at the same
    /// authorized checkpoint used by fiscal JET and Benford.
    pub fn fiscal_receivables(
        &mut self,
        capability: &fa_policy::Capability,
        request: &crate::fiscal_audit::FiscalRequest,
    ) -> Outcome<crate::fiscal_audit::FiscalReceivables> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.fiscal_receivables(
            &purposes, capability, request,
        )))
    }

    /// Run one family over whole entries in the registered fiscal year.
    pub fn fiscal_procedures(
        &mut self,
        capability: &fa_policy::Capability,
        request: &crate::fiscal_audit::FiscalRequest,
        family: crate::fiscal_audit::FiscalFamily,
        budget: Option<u64>,
    ) -> Outcome<crate::fiscal_audit::FiscalRuns> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.fiscal_procedures(
            &purposes, capability, request, family, budget,
        )))
    }

    /// Resolve the bank inventory at the caller's admitted prefix before
    /// opening any statement. As in a close checkpoint, verify the entry
    /// history too, so a missing control cannot hide a duplicate mapping.
    pub(crate) fn bank_review_instruments(
        &mut self,
        capability: &fa_journal::Capability,
        known_at: Option<CommitSeq>,
    ) -> Outcome<(CommitSeq, fa_journal::ReaSnapshot)> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.bank_review_instruments(
            &purposes, capability, known_at,
        )))
    }

    /// Resolve a unique BankAccount and its eligible ledger leaf at the
    /// selected prefix under current authority, before receiving statement bytes.
    pub fn bank_preview_target(
        &mut self,
        capability: &fa_journal::Capability,
        code: &str,
        known_at: Option<CommitSeq>,
    ) -> Outcome<(CommitSeq, fa_journal::InstrumentRow)> {
        let purposes = self.purposes();
        let target = with_store!(&mut self.store, core => self.runtime.block_on(core.bank_target(
            &purposes, capability, code, known_at,
        )))?;
        Ok(target.map(|(at, instrument, _)| (at, instrument)))
    }

    /// Admit the open draft's owner and resolve its bank before opening
    /// an input stream. A draft append does not require trunk write authority.
    pub fn draft_bank_target(
        &mut self,
        capability: &fa_journal::Capability,
        name: &str,
        instrument: &str,
    ) -> Outcome<crate::bank::BankImportTarget> {
        let cx = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.draft_bank_target(
            &cx, capability, name, instrument,
        )))
    }

    /// Seal the statement as a draft source. The receipt refers to a
    /// DraftControl entry, never an ordinary Docket import.
    pub fn plan_bank_statement(
        &mut self,
        capability: &fa_journal::Capability,
        name: &str,
        instrument: &str,
        request: crate::bank::BankImportRequest,
    ) -> Outcome<(fa_journal::DraftRecorded, crate::bank::BankImportManifest)> {
        let cx = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.plan_bank_statement(
            &cx, capability, name, instrument, request,
        )))
    }

    pub(crate) fn unique_draft_bank_source(
        &self,
        capability: &fa_journal::Capability,
        request: &fa_journal::DraftRehearsalRequest,
        instrument: Option<VId>,
    ) -> Outcome<(VId, fa_model::Oid)> {
        let cx = self.purposes();
        with_store!(&self.store, core => core.query(&cx, |db, book| {
            Ok(fa_journal::draft::bank::unique_source(
                db, &cx, book, capability, request, instrument,
            )?)
        }))
    }

    pub(crate) fn read_draft_bank_source(
        &self,
        capability: &fa_journal::Capability,
        request: &fa_journal::DraftRehearsalRequest,
        instrument: VId,
        manifest: fa_model::Oid,
    ) -> Outcome<(fa_journal::DraftSourceRecord, Vec<u8>)> {
        let cx = self.purposes();
        with_store!(&self.store, core => core.query(&cx, |db, book| {
            Ok(fa_journal::draft::bank::read(
                db, &cx, book, capability, request, instrument, manifest,
            )?)
        }))
    }

    /// Called after bank matching has admitted the selected prefix and
    /// hydrated its history. The journal checks read authority again.
    pub(crate) fn bank_draft_opening(
        &self,
        capability: &fa_journal::Capability,
        name: &str,
        known_at: CommitSeq,
    ) -> Outcome<Option<(fa_journal::DraftBody, fa_journal::DraftSourceRecord)>> {
        let purposes = self.purposes();
        let request = fa_journal::DraftRehearsalRequest {
            name: name.to_owned(),
            known_at,
        };
        with_store!(&self.store, core => core.query(&purposes, |db, book| {
            Ok(fa_journal::draft::empty_draft_opening(
                db, &purposes, book, capability, &request,
            )?)
        }))
    }

    pub(crate) fn bank_input_history(
        &mut self,
        capability: &fa_journal::Capability,
        previous_manifest: Option<fa_model::Oid>,
        statement_oid: fa_model::Oid,
        known_at: CommitSeq,
    ) -> Outcome<crate::bank::BankInputHistory> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.bank_input_history(
            &purposes, capability, previous_manifest, statement_oid, known_at,
        )))
    }

    pub(crate) fn match_bank_preview(
        &mut self,
        capability: &fa_journal::Capability,
        input: &crate::bank::BankPreview,
        at: CommitSeq,
        date_window_days: u32,
    ) -> Outcome<crate::bank::BankMatchReport> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.match_bank_preview(
            &purposes, capability, input, at, date_window_days,
        )))
    }

    /// Reopen and verify a retained bank import, then return deterministic
    /// exact-amount/date/reference proposals at one journal prefix. The
    /// capability holds read and reconcile; this confirms no match and posts
    /// no monetary entry or reconciliation lock.
    pub fn match_bank_statement(
        &mut self,
        capability: &fa_journal::Capability,
        request: crate::bank::BankMatchRequest,
    ) -> Outcome<crate::bank::BankMatchReport> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.match_bank_statement(
            &purposes, capability, request,
        )))
    }

    /// Compare one item in three retained CSV documents under current source
    /// disclosure and reconcile authority. The result is advisory and its
    /// digest can be replayed at the returned historical prefix; no payment,
    /// match confirmation or certificate is published.
    pub fn match_three_way(
        &mut self,
        capability: &fa_journal::Capability,
        request: crate::matching::ThreeWayMatchRequest,
    ) -> Outcome<crate::matching::ThreeWayMatchReport> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.match_three_way(
            &purposes, capability, request,
        )))
    }

    /// Compare every item across three complete retained purchase documents,
    /// including missing lines, under current source-disclosure authority.
    pub fn match_three_way_documents(
        &mut self,
        capability: &fa_journal::Capability,
        request: crate::matching::ThreeWayDocumentMatchRequest,
    ) -> Outcome<crate::matching::ThreeWayDocumentMatchReport> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.match_three_way_documents(
            &purposes, capability, request,
        )))
    }

    /// Confirm one exact retained bank-line proposal. Its immutable receipt
    /// binds the actual cash-leg ordinal and the current confirming principal.
    pub fn confirm_bank_statement_match(
        &mut self,
        capability: &fa_journal::Capability,
        request: crate::bank::BankConfirmationRequest,
    ) -> Outcome<crate::bank::BankMatchRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.confirm_bank_statement_match(
            &purposes, capability, request,
        )))
    }

    /// The immutable confirmation inventory for one retained bank statement
    /// at a selected journal prefix, under current source-read authority.
    pub fn bank_confirmation_status(
        &mut self,
        capability: &fa_journal::Capability,
        request: crate::bank::BankStatusRequest,
    ) -> Outcome<crate::bank::BankConfirmationStatus> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.bank_confirmation_status(
            &purposes, capability, request,
        )))
    }

    /// Attest a retained statement's exact cumulative cash closing at the
    /// explicitly reviewed prefix. The native commit establishes the account's
    /// reconciliation cutoff without posting or modifying any amount.
    pub fn reconcile_bank_statement(
        &mut self,
        capability: &fa_journal::Capability,
        request: crate::bank::BankReconciliationRequest,
    ) -> Outcome<crate::bank::BankReconciliationRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.reconcile_bank_statement(
            &purposes, capability, request,
        )))
    }

    /// Close a statement with explicit immutable uncleared cash-leg references.
    /// The kernel derives the amounts and checks the bridge; it posts no money.
    pub fn reconcile_bank_statement_with_outstanding(
        &mut self,
        capability: &fa_journal::Capability,
        request: crate::bank::BankReconciliationRequest,
        outstanding: Vec<crate::bank::BankOutstandingLeg>,
    ) -> Outcome<crate::bank::BankReconciliationRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.reconcile_bank_statement_with_outstanding(
            &purposes, capability, request, outstanding,
        )))
    }

    /// Reverify each original closing claim and compare its cash contribution
    /// and active match sets with one selected prefix under current authority.
    /// No governed statement or counterparty text is disclosed.
    pub fn bank_reconciliation_status(
        &mut self,
        capability: &fa_journal::Capability,
        request: crate::bank::BankStatusRequest,
    ) -> Outcome<crate::bank::BankReconciliationStatus> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.bank_reconciliation_status(
            &purposes, capability, request,
        )))
    }

    /// Admit an explicit metadata history selector without hydrating the
    /// retained prefix. Current authority precedes the host's book stamp.
    pub fn admit_bank_match_history(
        &self,
        capability: &fa_journal::Capability,
        known_at: Option<CommitSeq>,
    ) -> Outcome<CommitSeq> {
        with_store!(&self.store, core => core.admit_bank_match_history(
            &self.purposes(), capability, known_at,
        ))
    }

    /// Metadata-only immutable match and unmatch history. Current Read and
    /// Reconcile authority must reach the selected prefix before native
    /// history is hydrated; source document bytes are not disclosed.
    pub fn bank_match_history(
        &mut self,
        capability: &fa_journal::Capability,
        known_at: Option<CommitSeq>,
        statement_oid: Option<fa_model::Oid>,
    ) -> Outcome<crate::bank::BankMatchHistory> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.bank_match_history(
            &purposes, capability, known_at, statement_oid,
        )))
    }

    /// Append an attributable release of one exact bank confirmation without
    /// modifying the original fact or posting a monetary journal entry.
    pub fn unmatch_bank_match(
        &mut self,
        capability: &fa_journal::Capability,
        request: crate::bank::BankUnmatchRequest,
    ) -> Outcome<crate::bank::BankUnmatchRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.unmatch_bank_match(
            &purposes, capability, request,
        )))
    }

    /// The receipt of the import run whose control entry is `run`.
    pub fn read_run(
        &self,
        capability: &fa_policy::Capability,
        run: VId,
    ) -> Outcome<Option<fa_journal::RunReceipt>> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.read_run(&scope.purposes, run))?,
        ))
    }

    /// Hand the document at `document` on from the capability's holder (its
    /// current custodian) to `to`, as a journaled custody event.
    pub fn transfer_custody(
        &mut self,
        capability: &fa_journal::Capability,
        document: &fa_model::Oid,
        to: VId,
    ) -> Outcome<fa_journal::CustodyMoved> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.transfer_custody(
            &purposes, capability, document, to,
        )))
    }

    /// The document's chain of custody, verified, oldest first.
    pub fn custody_chain(
        &self,
        capability: &fa_policy::Capability,
        document: &fa_model::Oid,
    ) -> Outcome<Vec<(fa_journal::CustodyEvent, CommitSeq)>> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.custody_chain(&scope.purposes, document))?,
        ))
    }

    /// Place a legal hold (plan §8.5) over `reach` — named entries,
    /// documents or parties of this book, or everything it recorded through
    /// a sequence — on the authority of the document `authority`, as the
    /// capability's holder. Each held subject is pinned against erasure,
    /// garbage collection and retention expiry until the hold is released.
    pub fn place_legal_hold(
        &mut self,
        capability: &fa_journal::Capability,
        reach: fa_journal::HoldReach,
        authority: &fa_model::Oid,
        idempotency_key: &[u8],
        effective_date: DateDay,
        description: &str,
    ) -> Outcome<fa_journal::LegalHoldPlaced> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.place_legal_hold(
            &purposes, capability, reach, authority, idempotency_key, effective_date, description,
        )))
    }

    /// Plan the release of `hold` by `principal` without committing: the
    /// hold must be active. Approvers bind [`Book::legal_hold_release_digest`];
    /// [`Book::release_legal_hold`] commits exactly the planned proposal.
    pub fn plan_legal_hold_release(
        &self,
        capability: &fa_policy::Capability,
        hold: VId,
        principal: VId,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::ReleasePlan> {
        with_store!(&self.store, core => core.plan_legal_hold_release(
            &self.purposes(), capability, hold, principal, effective_date, idempotency_key,
        ))
    }

    /// The digest an approval of a planned release binds.
    pub fn legal_hold_release_digest(
        &self,
        plan: &fa_journal::ReleasePlan,
    ) -> Result<[u8; 32], BookError> {
        with_store!(&self.store, core => core.legal_hold_release_digest(plan))
    }

    /// Commit a planned release under `capability`, citing `approvals` of
    /// its digest (the `legal-hold-release` row: a Human other than the
    /// preparer).
    pub fn release_legal_hold(
        &mut self,
        plan: &fa_journal::ReleasePlan,
        capability: &fa_journal::Capability,
        approvals: &[fa_model::ApprovalRef],
    ) -> Outcome<fa_journal::LegalHoldReleased> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.release_legal_hold(
            &purposes, plan, capability, approvals,
        )))
    }

    /// The legal hold placed as `hold`, with its release if one is recorded.
    pub fn legal_hold(
        &self,
        capability: &fa_policy::Capability,
        hold: VId,
    ) -> Outcome<Option<fa_journal::LegalHold>> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.legal_hold(&scope.purposes, hold))?,
        ))
    }

    /// Build the sealed `PolicyControl` proposal that activates `policy`
    /// without committing; two independent Human approvers bind its
    /// `proposal_digest()` before [`Book::activate_retention_policy`].
    pub fn prepare_retention_activation(
        &self,
        principal: VId,
        policy: &fa_journal::RetentionPolicy,
        idempotency_key: &[u8],
        description: &str,
    ) -> Result<fa_model::EntryPayload, BookError> {
        with_store!(&self.store, core => core.prepare_retention_activation(
            &self.purposes(), principal, policy, idempotency_key, description,
        ))
    }

    /// Activate a [`fa_journal::RetentionPolicy`] with dual control (plan §8.5, §14.3).
    pub fn activate_retention_policy(
        &mut self,
        req: fa_journal::RetentionActivationRequest,
    ) -> Outcome<fa_journal::RetentionPolicyActivated> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.activate_retention_policy(&purposes, req)
        ))
    }

    /// Read all active [`fa_journal::RetentionPolicy`] objects recorded in this book.
    pub fn active_retention_policies(
        &self,
        capability: &fa_policy::Capability,
    ) -> Outcome<Vec<fa_journal::ActiveRetentionPolicy>> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.active_retention_policies(&scope.purposes))?,
        ))
    }

    /// Calibrate a registered Lantern procedure's threshold parameter on clean
    /// nonconformity scores and labeled evaluation items under this book's
    /// current security policy epoch (plan §11.9, bead fa-4psc).
    #[allow(clippy::too_many_arguments)]
    pub fn calibrate_procedure_threshold(
        &self,
        procedure_id: &str,
        parameter_name: &str,
        clean_calibration_scores: &[i128],
        labeled_eval_items: &[(i128, bool)],
        candidate_thresholds: &[i128],
        target_alpha_bps: u32,
        delta_bps: u32,
        requested_policy_epoch: Option<[u8; 32]>,
    ) -> Result<fa_lantern::DetectorThresholdCard, BookError> {
        with_store!(&self.store, core => core.calibrate_procedure_threshold(
            &self.purposes(),
            procedure_id,
            parameter_name,
            clean_calibration_scores,
            labeled_eval_items,
            candidate_thresholds,
            target_alpha_bps,
            delta_bps,
            requested_policy_epoch,
        ))
    }

    /// Verify all retention policies recorded in this book against their
    /// `PolicyControl` entries, canonical policy bodies, and authority documents.
    pub fn verify_retention_policies(
        &self,
    ) -> Result<fa_journal::RetentionVerification, BookError> {
        with_store!(&self.store, core => core.verify_retention_policies(&self.purposes()))
    }

    /// Seal a binary tag payload using this book's explicitly supplied entropy capability.
    pub fn seal_tag_bytes(
        &self,
        bytes: Vec<u8>,
    ) -> Result<Erasable<fa_model::TagValue>, BookError> {
        with_store!(&self.store, core => core.seal_tag_bytes(&self.purposes(), bytes))
    }

    /// Anchor this book as an `AdjustmentLayer` referencing `parent_book_id`
    /// at committed sequence `parent_known_at` (plan §12.2, bead `fa-259c`).
    pub fn anchor_adjustment_layer(
        &mut self,
        capability: &fa_policy::Capability,
        parent_book_id: fa_model::Id128,
        parent_known_at: CommitSeq,
    ) -> Outcome<crate::consolidation::AdjustmentLayerAnchored> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.anchor_adjustment_layer(&purposes, capability, parent_book_id, parent_known_at)
        ))
    }

    /// Read this book's [`crate::BookKind`] (`Primary` or `AdjustmentLayer`)
    /// as known at `known_at` (`HEAD` when `None`).
    pub fn book_kind_at(
        &self,
        known_at: Option<CommitSeq>,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::BookKind> {
        with_store!(&self.store, core => core.book_kind_at(&self.purposes(), known_at, capability))
    }

    /// Attach a sealed `fa.book_to_book` reason-code and rule-version tag to an
    /// adjustment entry proposal before planning or posting in an `AdjustmentLayer` book.
    pub fn attach_book_to_book_tag(
        &self,
        proposal: &mut fa_model::EntryPayload,
        reason_code: crate::BookToBookReasonCode,
        rule_version_oid: fa_model::Oid,
    ) -> Result<(), BookError> {
        with_store!(&self.store, core => core.attach_book_to_book_tag(
            &self.purposes(),
            proposal,
            reason_code,
            rule_version_oid,
        ))
    }

    /// Replay a parent stock certificate against this book's retained native
    /// history under current whole-book Read authority. A content-addressed
    /// external certificate is not itself an authenticated parent source.
    pub fn replay_parent_trial_balance(
        &self,
        capability: &fa_policy::Capability,
        certificate: &crate::ReportCertificate,
    ) -> Outcome<crate::consolidation::ReplayedParentTrialBalance> {
        with_store!(&self.store, core => core.replay_parent_trial_balance(
            &self.purposes(), capability, certificate,
        ))
    }

    /// Replay this adjustment layer's native stock and combine it with a
    /// complete replayed immediate parent. The returned opaque source retains
    /// every ancestor, gross posted column and unresolved reservation. Requires
    /// current whole-book Read and Reconcile authority to verify each bridge.
    pub fn replay_layered_parent_trial_balance(
        &self,
        capability: &fa_policy::Capability,
        certificate: &crate::ReportCertificate,
        parent: &crate::consolidation::ReplayedParentTrialBalance,
    ) -> Outcome<crate::consolidation::ReplayedParentTrialBalance> {
        with_store!(&self.store, core => core.replay_layered_parent_trial_balance(
            &self.purposes(), capability, certificate, parent,
        ))
    }

    /// Reconcile a parent source replayed against its native book, checking
    /// full unit identity for all nonzero parent and adjustment-layer rows.
    pub fn reconcile_book_to_book_from_parent(
        &self,
        capability: &fa_policy::Capability,
        parent: &crate::consolidation::ReplayedParentTrialBalance,
        period: Option<&str>,
        as_of: Option<fa_time::DateDay>,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::consolidation::BookToBookReconciliation> {
        with_store!(&self.store, core => core.reconcile_book_to_book_from_parent(
            &self.purposes(), capability, parent, period, as_of, known_at,
        ))
    }

    /// Arithmetic bridge over caller-supplied parent stock rows. This legacy
    /// helper does not authenticate their source or unit definitions; use
    /// [`Self::reconcile_book_to_book_from_parent`] for native source replay.
    #[allow(clippy::too_many_arguments)]
    pub fn reconcile_book_to_book(
        &self,
        capability: &fa_policy::Capability,
        parent_book_id: fa_model::Id128,
        parent_known_at: CommitSeq,
        parent_tb: &fa_registers::TrialBalance,
        period: Option<&str>,
        as_of: Option<fa_time::DateDay>,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::consolidation::BookToBookReconciliation> {
        with_store!(&self.store, core => core.reconcile_book_to_book(
            &self.purposes(),
            capability,
            parent_book_id,
            parent_known_at,
            parent_tb,
            period,
            as_of,
            known_at,
        ))
    }

    /// Check active holds and retention floors for a candidate cut without publishing.
    pub fn evaluate_retention_cut(
        &self,
        capability: &fa_journal::Capability,
        subject: VId,
        cut_at_seq: CommitSeq,
        cut_at_day: DateDay,
    ) -> Outcome<()> {
        with_store!(&self.store, core => core.evaluate_retention_cut(
            &self.purposes(), capability, subject, cut_at_seq, cut_at_day,
        ))
    }

    /// Request a retention cut, subject to active holds, floors and substrate support.
    pub fn retention_cut(
        &self,
        capability: &fa_journal::Capability,
        subject: VId,
        cut_at_seq: CommitSeq,
        cut_at_day: DateDay,
    ) -> Outcome<()> {
        with_store!(&self.store, core => core.retention_cut(
            &self.purposes(), capability, subject, cut_at_seq, cut_at_day,
        ))
    }

    /// Check that a register checkpoint cadence does not exceed any active
    /// retention floor in this book (plan §8.5, bead fa-9xf9).
    pub fn check_checkpoint_cadence(
        &self,
        capability: &fa_policy::Capability,
        cadence_commits: u64,
        cadence_days: Option<u32>,
    ) -> Outcome<Vec<fa_journal::ActiveRetentionPolicy>> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        with_store!(&self.store, core => core.check_checkpoint_cadence(
            &scope.purposes, cadence_commits, cadence_days,
        ))
    }

    /// Derive and record the redacted view of `oid` under the contract
    /// governing its kind (plan §9.6); the capability holds `privileged`.
    pub fn derive_redacted_view(
        &mut self,
        capability: &fa_journal::Capability,
        oid: &fa_model::Oid,
    ) -> Outcome<fa_journal::ViewDerived> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.derive_redacted_view(
            &purposes, capability, oid,
        )))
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

    /// Every document the book holds at `known_at`, as public metadata
    /// (plan §9.6); never the bytes.
    pub fn documents(
        &self,
        known_at: Option<CommitSeq>,
    ) -> Outcome<Vec<fa_journal::evidence::DocumentSummary>> {
        with_store!(&self.store, core => core.documents(&self.purposes(), known_at))
    }

    /// The legal holds active on `subject`, ascending.
    pub fn legal_holds_on(
        &self,
        capability: &fa_policy::Capability,
        subject: VId,
    ) -> Outcome<Vec<VId>> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.legal_holds_on(&scope.purposes, subject))?,
        ))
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

    /// Record a `Reviewed` attestation over the document at `document`
    /// (plan §9.3) by the capability's holder, who must hold `approve` and
    /// must not have uploaded it; a self-sourced document then counts toward
    /// the evidence minimum of entries posted after it.
    pub fn record_review(
        &mut self,
        capability: &fa_journal::Capability,
        document: &fa_model::Oid,
        against: Vec<fa_model::Oid>,
    ) -> Outcome<fa_journal::Attested> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.record_review(
            &purposes, capability, document, against,
        )))
    }

    /// Record a `Confirmed` attestation over the confirmation response at
    /// `document` (plan §11.12, AS 2310): what `by_party` confirmed, as the
    /// capability's holder (holding `produce`) states it.
    pub fn record_confirmation(
        &mut self,
        capability: &fa_journal::Capability,
        document: &fa_model::Oid,
        by_party: VId,
        balance: fa_money::Amount,
        as_of: DateDay,
    ) -> Outcome<fa_journal::Attested> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.record_confirmation(
            &purposes, capability, document, by_party, balance, as_of,
        )))
    }

    /// Record management's `Represented` attestation over the representation
    /// letter at `document` (plan §11.12, AS 2805) by the capability's holder,
    /// who holds `approve`.
    pub fn record_representation(
        &mut self,
        capability: &fa_journal::Capability,
        document: &fa_model::Oid,
        claims: &[String],
        as_of: DateDay,
    ) -> Outcome<fa_journal::Attested> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.record_representation(
            &purposes, capability, document, claims, as_of,
        )))
    }

    /// Record the preparer's `ManualAssertion` over `proposal` (plan §9.2):
    /// no document exists, for a registered `reason_code`, as `statement`
    /// says (sealed under the book key with fresh entropy). Posting that
    /// exact proposal then meets the minimum where its class admits one.
    pub fn record_manual_assertion(
        &mut self,
        capability: &fa_journal::Capability,
        proposal: &fa_model::EntryPayload,
        reason_code: u16,
        statement: &str,
    ) -> Outcome<fa_journal::Attested> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.record_manual_assertion(
            &purposes, capability, proposal, reason_code, statement,
        )))
    }

    /// `AttachEvidence` (plan §9.2; bead fa-81lu): record `supplement`
    /// against its committed entry, which never changes. The kernel admits
    /// `post` before any read and witnesses the entry's digest.
    pub fn attach_evidence(
        &mut self,
        capability: &fa_journal::Capability,
        supplement: &fa_journal::evidence::SupplementalEvidence,
    ) -> Outcome<fa_journal::evidence::EvidenceAttached> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.attach_evidence(
            &purposes, capability, supplement,
        )))
    }

    /// Evaluate a lawful erasure request for `subject` (plan §8.5): admits
    /// `erase` before any read, checks capability currency and revocation,
    /// refuses active legal holds (`FA-REF-117`), and otherwise returns the
    /// registered interim absence (`FA-REF-088`).
    pub fn erasure_cut(
        &self,
        capability: &fa_journal::Capability,
        subject: VId,
    ) -> Result<Refusal, BookError> {
        with_store!(&self.store, core => core.erasure_cut(&self.purposes(), capability, subject))
    }

    /// Evaluate a `RegisterEquals` balance assertion for `key` at `known_at`
    /// (head when `None`; plan §9.4). Admits whole-book `Read` at `known_at`
    /// or current trunk `Reconcile` authority covering `known_at`.
    pub fn evaluate_register_equals(
        &self,
        capability: &fa_policy::Capability,
        key: &fa_registers::EntityCellKey,
        known_at: Option<CommitSeq>,
    ) -> Outcome<fa_registers::RegisterEquals> {
        let purposes = match self.read_scope_in(&self.root, capability.holder(), capability)? {
            Ok(scope) => match scope.admit_whole_book(known_at)? {
                Ok(_) => scope.purposes,
                Err(read_refusal) => match self.admit_reconcile_whole_book(capability, known_at)? {
                    Ok(purposes) => purposes,
                    Err(_) => return Ok(Err(read_refusal)),
                },
            },
            Err(read_refusal) => match self.admit_reconcile_whole_book(capability, known_at)? {
                Ok(purposes) => purposes,
                Err(reconcile_refusal) => {
                    if fa_journal::attestation::admit_reconciler(capability, self.context().book_id)
                        .is_ok()
                    {
                        return Ok(Err(reconcile_refusal));
                    }
                    return Ok(Err(read_refusal));
                }
            },
        };
        Ok(Ok(
            with_store!(&self.store, core => core.evaluate_register_equals(&purposes, key, known_at))?,
        ))
    }

    fn admit_reconcile_whole_book(
        &self,
        capability: &fa_policy::Capability,
        known_at: Option<CommitSeq>,
    ) -> Outcome<fgdb_types::PurposeContexts> {
        if let Err(refusal) =
            fa_journal::attestation::admit_reconciler(capability, self.context().book_id)
        {
            return Ok(Err(refusal));
        }
        let mut reach = fa_policy::Reach::whole_book(true);
        if let Some(seq) = known_at {
            reach.observes = fa_policy::Observes::At(seq);
        }
        if let Err(denial) = fa_policy::reach(capability, &reach, None) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        match self.admit_current(capability)? {
            Ok(()) => Ok(Ok(self.purposes())),
            Err(refusal) => Ok(Err(refusal)),
        }
    }

    /// Record `claim` as an immutable `RegisterEquals` attestation resting on
    /// `evidence` (plan §9.4).
    pub fn record_register_equals(
        &mut self,
        capability: &fa_journal::Capability,
        claim: &fa_registers::RegisterEquals,
        evidence: Vec<fa_model::Oid>,
    ) -> Outcome<fa_journal::Attested> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.record_register_equals(
            &purposes, capability, claim, evidence,
        )))
    }

    /// Check whether the `RegisterEquals` attestation at `vid` holds at its
    /// recorded sequence (plan §9.4).
    /// Whether a committed `RegisterEquals` attestation still holds against
    /// the current journal fold. Admits whole-book `Read` or current trunk
    /// `Reconcile` authority.
    pub fn assertion_holds(
        &self,
        capability: &fa_policy::Capability,
        vid: VId,
    ) -> Outcome<Option<bool>> {
        let purposes = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope.purposes,
            Err(read_refusal) => match self.admit_reconcile_whole_book(capability, None)? {
                Ok(purposes) => purposes,
                Err(reconcile_refusal) => {
                    if fa_journal::attestation::admit_reconciler(capability, self.context().book_id)
                        .is_ok()
                    {
                        return Ok(Err(reconcile_refusal));
                    }
                    return Ok(Err(read_refusal));
                }
            },
        };
        Ok(Ok(
            with_store!(&self.store, core => core.assertion_holds(&purposes, vid))?,
        ))
    }

    /// Read a committed entry back by its derived identity, verifying its digests.
    pub fn read_entry(&self, vid: VId) -> Result<Option<(Entry, CommitSeq)>, BookError> {
        with_store!(&self.store, core => core.read_entry(&self.purposes(), vid))
    }

    /// Read one complete entry at HEAD under `principal`'s current capability.
    /// Each leg must lie within the admitted accounts, and the entry must
    /// satisfy its class, period and effective-date caveats. An entry outside
    /// that scope returns `None`, just like an absent entry. The read does not
    /// change the journal or authorize access to related entries or documents.
    /// Historical and draft-confined capabilities are refused before lookup.
    pub fn read_entry_scoped_at_head(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        vid: VId,
    ) -> Outcome<Option<(Entry, CommitSeq)>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => core.read_entry_scoped_at_head(
            &purposes, principal, capability, vid,
        ))
    }

    /// Look up a single monetary publication at HEAD after grant rotation. The
    /// original posting principal and key identify the request; the current
    /// reader's complete entry scope governs its visibility.
    pub fn lookup_posted_entry_at_head(
        &mut self,
        reader: VId,
        capability: &fa_policy::Capability,
        posting_principal: VId,
        key: &[u8],
    ) -> Outcome<Option<(VId, Entry, CommitSeq)>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => core.lookup_posted_entry_at_head(
            &purposes, reader, capability, posting_principal, key,
        ))
    }

    /// Every committed entry in this book that supersedes `vid`, in recorded order.
    pub fn superseded_by(&self, vid: VId) -> Result<Vec<fa_model::Supersession>, BookError> {
        with_store!(&self.store, core => core.superseded_by(&self.purposes(), vid))
    }

    /// Explain the evidence closure for an entry without reading document payload bytes.
    pub fn explain_entry_evidence(
        &self,
        entry_vid: VId,
    ) -> Result<Option<fa_journal::EvidenceExplanation>, BookError> {
        with_store!(&self.store, core => core.explain_entry_evidence(&self.purposes(), entry_vid))
    }

    /// Explain the complete `SUPERSEDES` lineage component containing `entry_vid`
    /// and its net economic effect under `registries/supersession_kinds.toml` (`fa-oz3`).
    pub fn explain_entry_lineage(
        &self,
        entry_vid: VId,
        known_at: Option<CommitSeq>,
    ) -> Result<Option<fa_journal::LineageReport>, BookError> {
        with_store!(&self.store, core => core.explain_entry_lineage(&self.purposes(), entry_vid, known_at))
    }

    /// Every period of the book in calendar order, with its current state.
    pub fn periods(&self) -> Result<Vec<PeriodRow>, BookError> {
        with_store!(&self.store, core => core.periods(&self.purposes()))
    }

    /// Recorded period-state transitions for `period_code` in commit order.
    pub fn period_transitions(
        &self,
        period_code: &str,
    ) -> Result<Vec<fa_journal::PeriodTransitionRecord>, BookError> {
        with_store!(&self.store, core => core.period_transitions(&self.purposes(), period_code))
    }

    /// The committed journal at `(known_at, effective_through)` in the
    /// interop shape every `fa-formats` exporter reads (plan §8.6, §15.9).
    pub fn format_journal(
        &self,
        capability: &fa_policy::Capability,
        effective_through: fa_time::DateDay,
        known_at: Option<CommitSeq>,
    ) -> Outcome<fa_formats::FormatJournal> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let seq = match scope.admit_as_of(effective_through, known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(with_store!(&self.store, core => core.format_journal(
            &scope.purposes, effective_through, Some(seq)
        ))?))
    }

    /// The FDIC Part 370 input snapshot at end of day `as_of`, as known at
    /// `known_at`, under whole-book read authority (plan §15.6 workflow 3,
    /// bead `fa-p370`; [`crate::part370`]).
    pub fn part370_book(
        &self,
        as_of: fa_time::DateDay,
        known_at: Option<CommitSeq>,
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_formats::part370::Part370BankBook> {
        with_store!(&self.store, core => core.part370_book(&self.purposes(), as_of, known_at, capability))
    }

    /// Historical role attribution and Closing-excluded income activity for
    /// XBRL v2. Current whole-book read authority precedes source observation.
    pub fn xbrl_report_inputs(
        &self,
        effective_through: fa_time::DateDay,
        known_at: Option<CommitSeq>,
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_formats::xbrl::XbrlReportInputs> {
        with_store!(&self.store, core => core.xbrl_report_inputs(&self.purposes(), effective_through, known_at, capability))
    }

    /// Where `AS ORIGINALLY REPORTED` pins `period_code`'s reads (plan §7.4):
    /// the known-at of the certificate its first StatementIssuance issued,
    /// else its first Lock transition.
    pub fn originally_reported(
        &self,
        capability: &fa_policy::Capability,
        period_code: &str,
    ) -> Outcome<fa_journal::OriginallyReported> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if let Err(refusal) = scope.admit_periods(&[period_code], None)? {
            return Ok(Err(refusal));
        }
        with_store!(&self.store, core => core.originally_reported(&scope.purposes, period_code))
    }

    /// Timed holds reached by the latest committed tick and still pending.
    pub fn due_holds(&self) -> Result<Vec<fa_journal::DueHold>, BookError> {
        with_store!(&self.store, core => core.due_holds(&self.purposes()))
    }

    /// Scheduled reversals reached by the latest tick, with their status.
    pub fn due_reversals(&self) -> Result<Vec<fa_journal::DueReversal>, BookError> {
        with_store!(&self.store, core => core.due_reversals(&self.purposes()))
    }

    /// The latest committed TimeEvidence tick, if any.
    pub fn latest_tick(
        &self,
        capability: &fa_policy::Capability,
    ) -> Outcome<Option<fa_journal::Tick>> {
        self.latest_tick_with(&self.root, capability)
    }

    /// Read the latest tick under the caller's serving context and authority.
    pub fn latest_tick_with(
        &self,
        cx: &Cx,
        capability: &fa_policy::Capability,
    ) -> Outcome<Option<fa_journal::Tick>> {
        let scope = match self.admit_whole_book_read(cx, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.latest_tick(&scope.purposes))?,
        ))
    }

    /// The latest corroborated TimeEvidence tick known at recorded frontier
    /// `at`: what a rendering of a report read at `at` is dated by, so the
    /// same report renders to the same bytes whenever it is rendered.
    pub fn corroborated_tick_at(
        &self,
        at: CommitSeq,
    ) -> Result<Option<fa_journal::Tick>, BookError> {
        with_store!(&self.store, core => core.corroborated_tick_at(&self.purposes(), at))
    }

    /// Read the corroborated tick at `at` under the caller's serving context
    /// and authority.
    pub fn corroborated_tick_at_with(
        &self,
        cx: &Cx,
        capability: &fa_policy::Capability,
        at: CommitSeq,
    ) -> Outcome<Option<fa_journal::Tick>> {
        let scope = match self.admit_whole_book_read(cx, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.corroborated_tick_at(&scope.purposes, at))?,
        ))
    }

    /// Journal the caller's clock observation under its context and
    /// capability. This adapter reads no clock and creates no runtime.
    pub async fn record_tick(
        &mut self,
        cx: &Cx,
        observed_utc_ns: u64,
        monotonic_ok: bool,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::Ticked> {
        let purposes = PurposeContexts::narrow_runtime_root(cx);
        with_store!(&mut self.store, core => core.record_tick(
            &purposes, observed_utc_ns, monotonic_ok, capability,
        ).await)
    }

    /// Expire at most `max_batch` due holds under the caller's context and
    /// the book's System capability, through the shared async core.
    pub async fn sweep_expiry(
        &mut self,
        cx: &Cx,
        capability: &fa_journal::Capability,
        max_batch: usize,
    ) -> Outcome<Option<fa_journal::SweepBatch>> {
        let purposes = PurposeContexts::narrow_runtime_root(cx);
        with_store!(&mut self.store, core => core.sweep_expiry(&purposes, capability, max_batch).await)
    }

    /// The admitted expiry batch and its actual discovery/validation reads,
    /// excluding index maintenance and other timed-work families.
    pub async fn sweep_expiry_with_witness(
        &mut self,
        cx: &Cx,
        capability: &fa_journal::Capability,
        max_batch: usize,
    ) -> Outcome<(Option<fa_journal::SweepBatch>, fa_journal::SweepReadWitness)> {
        let purposes = PurposeContexts::narrow_runtime_root(cx);
        with_store!(&mut self.store, core => core.sweep_expiry_with_witness(
            &purposes, capability, max_batch,
        ).await)
    }

    /// Examine at most `max_batch` reached schedules under the caller's
    /// context, minting admissible reversals and reporting blocked ones.
    pub async fn sweep_reversals(
        &mut self,
        cx: &Cx,
        capability: &fa_journal::Capability,
        max_batch: usize,
    ) -> Outcome<Option<fa_journal::ReversalBatch>> {
        let purposes = PurposeContexts::narrow_runtime_root(cx);
        with_store!(&mut self.store, core => core.sweep_reversals(&purposes, capability, max_batch).await)
    }

    /// Execute one bounded set of approved recurring occurrences reached by
    /// the latest committed tick, preserving typed blocked-occurrence reports.
    pub async fn sweep_recurring(
        &mut self,
        cx: &Cx,
        capability: &fa_journal::Capability,
        max_batch: usize,
    ) -> Outcome<Option<crate::RecurringBatch>> {
        let purposes = PurposeContexts::narrow_runtime_root(cx);
        with_store!(&mut self.store, core => core.sweep_recurring(&purposes, capability, max_batch).await)
    }

    /// The same recurring sweep with a daemon-owned verified lifecycle prefix.
    /// The kernel binds reuse to the native commit marker and rechecks current
    /// authority; a relevant change forces the authoritative full fold.
    pub async fn sweep_recurring_with_history(
        &mut self,
        cx: &Cx,
        capability: &fa_journal::Capability,
        max_batch: usize,
        history: &mut Option<crate::RecurringHistory>,
    ) -> Outcome<Option<crate::RecurringBatch>> {
        let purposes = PurposeContexts::narrow_runtime_root(cx);
        with_store!(&mut self.store, core => core.sweep_recurring_with_history(
            &purposes, capability, max_batch, history,
        ).await)
    }

    /// Drain expiry, reversal, and recurring batches under the latest tick.
    /// Each batch commits separately. If the executor expires after a
    /// commit, the result includes the completed batches and why it stopped.
    pub async fn sweep(
        &mut self,
        cx: &Cx,
        capability: &fa_journal::Capability,
        max_batch: usize,
    ) -> Outcome<fa_journal::Swept> {
        let purposes = PurposeContexts::narrow_runtime_root(cx);
        with_store!(&mut self.store, core => core.sweep(&purposes, capability, max_batch).await)
    }

    /// Drain expiry, reversal, and recurring batches synchronously under this
    /// book's runtime and the supplied System capability (`fa sweep now`,
    /// plan §5.4, §7.6, FA-CFG-02), advancing the disposable sweep index to
    /// the resulting head while the capability authorizes the sweep.
    pub fn sweep_now(
        &mut self,
        capability: &fa_journal::Capability,
        max_batch: usize,
    ) -> Outcome<fa_journal::Swept> {
        Ok(self
            .sweep_now_with_index_watermark(capability, max_batch)?
            .map(|(swept, _)| swept))
    }

    /// Run a manual sweep and return the source frontier confirmed by its
    /// final index maintenance. The watermark is absent when that maintenance
    /// did not run, including when the executor expired during the sweep.
    pub fn sweep_now_with_index_watermark(
        &mut self,
        capability: &fa_journal::Capability,
        max_batch: usize,
    ) -> Outcome<(fa_journal::Swept, Option<CommitSeq>)> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(async {
            let has_corroborated_tick =
                match core.preflight_indexed_sweep(&purposes, capability, max_batch)? {
                    Ok(has_tick) => has_tick,
                    Err(refusal) => return Ok(Err(refusal)),
                };
            // Index publication moves the frontier. Keep a finite capability's
            // recorded lifetime available for the sweep itself.
            if has_corroborated_tick && capability.expires_at().is_none() {
                core.advance_sweep_index(&purposes).await?;
            }
            let swept = match core.sweep(&purposes, capability, max_batch).await? {
                Ok(swept) => swept,
                Err(refusal) => return Ok(Err(refusal)),
            };
            let index_through = if swept.stopped.is_none()
                && (has_corroborated_tick
                    || !swept.expiry.is_empty()
                    || !swept.reversals.is_empty()
                    || !swept.recurring.is_empty())
            {
                Some(core.advance_sweep_index(&purposes).await?.through)
            } else {
                None
            };
            Ok(Ok((swept, index_through)))
        }))
    }

    /// [`Book::advance_sweep_index`] under the caller's context, for timed work
    /// already running inside a serving region (the `fad` timer cycle).
    pub async fn advance_sweep_index_with(
        &mut self,
        cx: &Cx,
    ) -> Result<fa_journal::SweepIndexState, BookError> {
        let purposes = PurposeContexts::narrow_runtime_root(cx);
        with_store!(&mut self.store, core => core.advance_sweep_index(&purposes).await)
    }

    /// Advance under the caller's context and retain reconstruction provenance.
    pub async fn advance_sweep_index_report(
        &mut self,
        cx: &Cx,
    ) -> Result<fa_journal::sweep::SweepIndexAdvance, BookError> {
        let purposes = PurposeContexts::narrow_runtime_root(cx);
        with_store!(&mut self.store, core => core.advance_sweep_index_report(&purposes).await)
    }

    /// Advance the disposable paged sweep index over the committed delta stream
    /// to the current head (plan §5.4, §7.6, FA-CFG-02).
    pub fn advance_sweep_index(&mut self) -> Result<fa_journal::SweepIndexState, BookError> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.advance_sweep_index(&purposes)))
    }

    /// Rebuild the disposable paged sweep index from the authoritative journal
    /// at the current head (plan §5.4, §7.6, FA-CFG-02).
    pub fn rebuild_sweep_index(&mut self) -> Result<fa_journal::SweepIndexState, BookError> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.rebuild_sweep_index(&purposes)))
    }

    /// Refold the disposable paged sweep index from the authoritative journal
    /// and report any drift without mutating the book (plan §5.4, §7.6).
    pub fn verify_sweep_index(
        &self,
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_journal::SweepIndexVerification> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.verify_sweep_index(&scope.purposes))?,
        ))
    }

    /// Every account of the chart, sorted by code.
    pub fn accounts(&self) -> Result<Vec<AccountRow>, BookError> {
        with_store!(&self.store, core => core.accounts(&self.purposes()))
    }

    /// The journaled chart at a recorded prefix under current read
    /// authority: accounts, effectivity, parents and children (plan §4.3).
    pub fn chart_at(
        &self,
        known_at: CommitSeq,
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_journal::chart::ChartSnapshot> {
        with_store!(&self.store, core =>
            core.chart_at(&self.purposes(), known_at, capability)
        )
    }

    /// Accounts from a recorded chart prefix under current read authority.
    pub fn accounts_at(
        &self,
        known_at: CommitSeq,
        capability: &fa_policy::Capability,
    ) -> Outcome<Vec<AccountRow>> {
        with_store!(&self.store, core =>
            core.accounts_at(&self.purposes(), known_at, capability)
        )
    }

    /// Lint a statement definition against the chart at `known_at` under
    /// current whole-book read authority (`fa statement lint`; plan §12.1,
    /// FA-INV-04): the chart a statement folds at that frontier.
    pub fn lint_statement(
        &self,
        definition: &str,
        known_at: CommitSeq,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::StatementLintReport> {
        let chart = match self.accounts_at(known_at, capability)? {
            Ok(chart) => chart,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(crate::statements::lint(definition, &chart))
    }

    /// The register fold of one period (plan §5.3).
    pub fn fold_period(&self, period_code: &str) -> Result<Fold, BookError> {
        with_store!(&self.store, core => core.fold_period(&self.purposes(), period_code))
    }

    /// The register fold of each period, in order, from one read of the
    /// journal: each equals that period's [`Book::fold_period`].
    pub fn fold_periods(
        &self,
        capability: &fa_policy::Capability,
        period_codes: &[&str],
    ) -> Outcome<Vec<Fold>> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if let Err(refusal) = scope.admit_periods(period_codes, None)? {
            return Ok(Err(refusal));
        }
        Ok(Ok(
            with_store!(&self.store, core => core.fold_periods(&scope.purposes, period_codes))?,
        ))
    }

    /// Certify a trial balance without writing to the book. Retain the returned
    /// canonical certificate bytes to replay the exact historical report.
    pub fn certify_trial_balance(
        &self,
        selection: crate::TrialBalanceSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::CertifiedTrialBalance> {
        with_store!(&self.store, core => core.certify_trial_balance(&self.purposes(), selection, known_at))
    }

    /// Certify a trial balance, balance explanation or open-item report at one
    /// retained sequence. Creating the certificate does not write to the book.
    /// This requires resident history. After reopening a directory use
    /// [`Self::certify_report_with_history`] for historical or functional reports.
    pub fn certify_report(
        &self,
        selection: crate::ReportSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::CertifiedReport> {
        with_store!(&self.store, core => core.certify_report(&self.purposes(), selection, known_at))
    }

    /// Authenticate and load retained sources before certifying at the
    /// requested sequence. Requires whole-book Read and Produce authority.
    /// The mutable borrow is for the history window. No entry is written.
    pub fn certify_report_with_history(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        selection: crate::ReportSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::CertifiedReport> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.certify_report_with_history(
            &purposes, principal, capability, selection, known_at,
        )))
    }

    /// Evaluate an exact financial statement and optional comparative from
    /// authoritative journal payloads, without publishing any object.
    pub fn statement(
        &self,
        selection: crate::StatementSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::Statement> {
        with_store!(&self.store, core => core.statement(&self.purposes(), selection, known_at))
    }

    /// Prepare a company layout for two independent approvers. The review
    /// binds its exact bytes and the complete historical chart partition.
    pub fn plan_statement_definition(
        &self,
        capability: &fa_policy::Capability,
        definition: fa_statements::custom::CustomStatementDefinition,
        effective_from: DateDay,
        key: &[u8],
    ) -> Outcome<crate::statement_definition::StatementDefinitionPlan> {
        with_store!(&self.store, core => core.plan_statement_definition(
            &self.purposes(), capability, definition, effective_from, key,
        ))
    }

    /// Atomically retain a reviewed layout and its approved activation.
    pub fn activate_statement_definition(
        &mut self,
        capability: &fa_policy::Capability,
        plan: crate::statement_definition::StatementDefinitionPlan,
        approvals: Vec<fa_model::ApprovalRef>,
    ) -> Outcome<crate::statement_definition::ActivatedStatementDefinition> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.activate_statement_definition(
            &purposes, capability, plan, approvals,
        )))
    }

    /// Lint an editable company layout against one admitted historical chart.
    pub fn lint_statement_definition(
        &self,
        capability: &fa_policy::Capability,
        definition: &fa_statements::custom::CustomStatementDefinition,
        known_at: CommitSeq,
    ) -> Outcome<fa_statements::custom::StatementLintReport> {
        with_store!(&self.store, core => core.lint_statement_definition(
            &self.purposes(), capability, definition, known_at,
        ))
    }

    /// Resolve the layout activated for a name and effective reporting date.
    pub fn active_statement_definition(
        &self,
        capability: &fa_policy::Capability,
        name: &str,
        day: DateDay,
        known_at: CommitSeq,
    ) -> Outcome<Option<crate::statement_definition::ActivatedStatementDefinition>> {
        with_store!(&self.store, core => core.active_statement_definition(
            &self.purposes(), capability, name, day, known_at,
        ))
    }

    /// Enumerate every approved company layout at an admitted historical
    /// coordinate, ordered by name and bound to its immutable activation.
    pub fn active_statement_definitions(
        &self,
        capability: &fa_policy::Capability,
        day: DateDay,
        known_at: CommitSeq,
    ) -> Outcome<Vec<crate::statement_definition::ActivatedStatementDefinition>> {
        with_store!(&self.store, core => core.active_statement_definitions(
            &self.purposes(), capability, day, known_at,
        ))
    }

    /// Admit cash-policy input reads or publication under the same native
    /// authority law as preparation and activation.
    pub fn admit_cash_flow_policy(
        &self,
        capability: &fa_policy::Capability,
        preview: bool,
    ) -> Outcome<()> {
        with_store!(&self.store, core => core.admit_cash_flow_policy(
            &self.purposes(), capability, preview,
        ))
    }

    /// Prepare an immutable cash classification for two independent approvers.
    pub fn plan_cash_flow_policy(
        &self,
        capability: &fa_policy::Capability,
        definition: fa_model::CashFlowPolicyDefinition,
        effective_from: DateDay,
        key: &[u8],
    ) -> Outcome<crate::cash_flow_policy_activation::CashFlowPolicyPlan> {
        with_store!(&self.store, core => core.plan_cash_flow_policy(
            &self.purposes(), capability, definition, effective_from, key,
        ))
    }

    /// Publish the exact reviewed classification and its immutable activation.
    pub fn activate_cash_flow_policy(
        &mut self,
        capability: &fa_policy::Capability,
        plan: crate::cash_flow_policy_activation::CashFlowPolicyPlan,
        approvals: Vec<fa_model::ApprovalRef>,
    ) -> Outcome<crate::cash_flow_policy_activation::ActivatedCashFlowPolicy> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.activate_cash_flow_policy(
            &purposes, capability, plan, approvals,
        )))
    }

    /// Resolve one approved policy for a complete interval at a recorded prefix.
    pub fn active_cash_flow_policy(
        &self,
        capability: &fa_policy::Capability,
        name: &str,
        from: DateDay,
        through: DateDay,
        known_at: CommitSeq,
    ) -> Outcome<Option<crate::cash_flow_policy_activation::ActivatedCashFlowPolicy>> {
        with_store!(&self.store, core => core.active_cash_flow_policy(
            &self.purposes(), capability, name, from, through, known_at,
        ))
    }

    pub fn custom_statement(
        &self,
        capability: &fa_policy::Capability,
        selection: crate::CustomStatementSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::CustomStatementReport> {
        with_store!(&self.store, core => core.custom_statement(
            &self.purposes(), capability, selection, known_at,
        ))
    }

    pub fn certify_custom_statement(
        &self,
        capability: &fa_policy::Capability,
        selection: crate::CustomStatementSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::CertifiedReport> {
        with_store!(&self.store, core => core.certify_custom_statement(
            &self.purposes(), capability, selection, known_at,
        ))
    }

    /// Evaluate an approved company layout using retained functional amounts,
    /// with current authority and the complete historical source available.
    pub fn functional_custom_statement(
        &mut self,
        capability: &fa_policy::Capability,
        selection: crate::CustomStatementSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::CustomStatementReport> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.functional_custom_statement(
            &purposes, capability, selection, known_at,
        )))
    }

    /// Retain the approved layout, original valuations and optional presented
    /// view in a functional custom report certificate.
    pub fn certify_functional_custom_statement(
        &mut self,
        capability: &fa_policy::Capability,
        selection: crate::CustomStatementSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::CertifiedReport> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.certify_functional_custom_statement(
            &purposes, capability, selection, known_at,
        )))
    }

    /// Evaluate a statement in the historical book's functional currency.
    /// The admitted whole-book reader receives exact retained valuations;
    /// this hydrates history without publishing or revaluing any entry.
    pub fn functional_statement(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        selection: crate::StatementSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::Statement> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.functional_statement(
            &purposes, principal, capability, selection, known_at,
        )))
    }

    /// Certify functional stock/activity and comparative columns under
    /// current whole-book Read and Produce authority.
    pub fn certify_functional_statement(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        selection: crate::StatementSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::CertifiedStatement> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.certify_functional_statement(
            &purposes, principal, capability, selection, known_at,
        )))
    }

    /// Functional statement certification with retained TimeEvidence brackets.
    pub fn certify_functional_statement_at_instant(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        selection: crate::StatementSelection,
        requested_utc_ns: u64,
    ) -> Outcome<crate::CertifiedStatement> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.certify_functional_statement_at_instant(
            &purposes, principal, capability, selection, requested_utc_ns,
        )))
    }

    /// Certify the complete statement definition, chart partition, historical
    /// period columns and exact native-unit amounts without writing the book.
    pub fn certify_statement(
        &self,
        selection: crate::StatementSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::CertifiedStatement> {
        with_store!(&self.store, core => core.certify_statement(&self.purposes(), selection, known_at))
    }

    pub fn certify_statement_at_instant(
        &self,
        selection: crate::StatementSelection,
        requested_utc_ns: u64,
    ) -> Outcome<crate::CertifiedStatement> {
        with_store!(&self.store, core => core.certify_statement_at_instant(&self.purposes(), selection, requested_utc_ns))
    }

    /// Evaluate a regulatory schedule (plan §12.6, `fa statement
    /// regulatory`) from authoritative journal payloads, without publishing
    /// any object.
    pub fn regulatory_schedule(
        &self,
        capability: &fa_policy::Capability,
        selection: crate::RegulatorySelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::Statement> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let reach = crate::ReportSelection::RegulatorySchedule(Box::new(selection.clone()));
        if let Err(refusal) = scope.admit_report(&reach, known_at)? {
            return Ok(Err(refusal));
        }
        with_store!(&self.store, core => core.regulatory_schedule(&scope.purposes, selection, known_at))
    }

    /// Resolve a UTC instant from retained ticks without reading a clock.
    /// Keep the returned frontier and brackets with the resolved sequence.
    pub fn resolve_known_at_instant(
        &self,
        requested_utc_ns: u64,
    ) -> Outcome<fa_journal::InstantSelection> {
        with_store!(&self.store, core => core.resolve_known_at_instant(&self.purposes(), requested_utc_ns))
    }

    /// Certify a trial balance selected by a TimeEvidence instant. Replay
    /// preserves its original resolution even after later ticks are recorded.
    pub fn certify_trial_balance_at_instant(
        &self,
        selection: crate::TrialBalanceSelection,
        requested_utc_ns: u64,
    ) -> Outcome<crate::CertifiedTrialBalance> {
        with_store!(&self.store, core => core.certify_trial_balance_at_instant(&self.purposes(), selection, requested_utc_ns))
    }

    /// Certify any supported report with the original TimeEvidence frontier
    /// and tick brackets attached to its resolved historical sequence.
    pub fn certify_report_at_instant(
        &self,
        selection: crate::ReportSelection,
        requested_utc_ns: u64,
    ) -> Outcome<crate::CertifiedReport> {
        with_store!(&self.store, core => core.certify_report_at_instant(&self.purposes(), selection, requested_utc_ns))
    }

    /// Replay the report family and exact historical output selected by a
    /// certificate, including its account metadata and any time resolution.
    pub fn replay_report(
        &self,
        certificate: &crate::ReportCertificate,
    ) -> Outcome<crate::ReportOutput> {
        with_store!(&self.store, core => core.replay_report(&self.purposes(), certificate))
    }

    /// Reproduce the report at the certificate's fixed known-at sequence,
    /// refusing changed inputs, unavailable history or different output bytes.
    pub fn replay_trial_balance(
        &self,
        capability: &fa_policy::Capability,
        certificate: &crate::ReportCertificate,
    ) -> Outcome<TrialBalance> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let observed_seq = certificate
            .time_selection
            .as_ref()
            .map_or(certificate.known_at, |t| {
                certificate.known_at.max(CommitSeq(t.resolution.frontier))
            });
        if let Err(refusal) = scope.admit_report(&certificate.selection, Some(observed_seq))? {
            return Ok(Err(refusal));
        }
        with_store!(&self.store, core => core.replay_trial_balance(&scope.purposes, certificate))
    }

    pub fn certificate_status(
        &self,
        capability: &fa_policy::Capability,
        certificate: &crate::ReportCertificate,
    ) -> Outcome<crate::CertificateStatus> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        with_store!(&self.store, core => core.certificate_status(&scope.purposes, certificate))
    }

    pub(crate) fn certificate_status_internal(
        &self,
        certificate: &crate::ReportCertificate,
    ) -> Outcome<crate::CertificateStatus> {
        with_store!(&self.store, core => core.certificate_status(&self.purposes(), certificate))
    }

    /// Replay a complete report artifact, then check its own accounting scope
    /// for later contributing entries. Cash-flow families require independent
    /// replay expectations; neither a saved producer nor its digest grants
    /// authority. A status check publishes no object.
    ///
    /// Scratch rehearsal families require mutable synchronous replay and
    /// return Current/Changed rather than entry provenance. Use
    /// [`Self::draft_diff_status`] or [`Self::close_run_rehearsal_status`]
    /// for those complete reviews; the async-backed entry-status adapter
    /// cannot infer their freshness from the monetary source alone.
    pub fn report_artifact_status(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        bytes: &[u8],
        expected_digest: Option<&[u8; 32]>,
        expected: crate::ReportArtifactExpectation<'_>,
    ) -> Outcome<crate::CertificateStatus> {
        with_store!(&self.store, core => core.report_artifact_status(
            &self.purposes(), principal, capability, bytes, expected_digest, expected
        ))
    }

    /// Record one AccessEvent at the current head (plan §9.7, bead fa-7dw).
    pub fn record_access(
        &mut self,
        record: &crate::access_log::AccessRecord,
    ) -> Outcome<crate::access_log::RecordedAccess> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.record_access(&purposes, record)))
    }

    /// Every AccessEvent recorded after `since`, in recording order.
    pub fn access_log(
        &self,
        capability: &fa_policy::Capability,
        since: CommitSeq,
    ) -> Outcome<Vec<crate::access_log::RecordedAccess>> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(with_store!(&self.store, core => self.runtime.block_on(
            core.access_log(&scope.purposes, since)
        ))?))
    }

    /// Read a pinned access-log selection under current whole-book authority.
    pub fn read_access_log(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::AccessLogRequest,
    ) -> Outcome<crate::AccessLogReport> {
        with_store!(&self.store, core => core.read_access_log(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Certify the complete selected access events at their original prefix.
    pub fn certify_access_log(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::AccessLogRequest,
    ) -> Outcome<crate::CertifiedAccessLog> {
        with_store!(&self.store, core => core.certify_access_log(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Replay against retained native history; the saved producer is not authority.
    pub fn replay_access_log(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::AccessLogCertificate,
    ) -> Outcome<crate::AccessLogReport> {
        with_store!(&self.store, core => core.replay_access_log(
            &self.purposes(), principal, capability, certificate
        ))
    }

    pub fn access_log_certificate_status(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::AccessLogCertificate,
    ) -> Outcome<crate::AccessLogCertificateStatus> {
        with_store!(&self.store, core => core.access_log_certificate_status(
            &self.purposes(), principal, capability, certificate
        ))
    }

    /// Persist an immutable certificate under the presented principal's
    /// current `read` and `produce` authority, including on an exact retry.
    /// Retries return the original storage sequence without a write; neither
    /// retention nor retry changes the report's known-at or accounting fold.
    pub fn retain_certificate(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::ReportCertificate,
    ) -> Outcome<crate::RetainedCertificate> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.retain_certificate(&purposes, principal, capability, certificate)))
    }

    /// Load a retained artifact by its full public certificate digest.
    pub fn read_certificate(&self, digest: &[u8; 32]) -> Outcome<crate::ReportCertificate> {
        let purposes = self.purposes();
        with_store!(&self.store, core => self.runtime.block_on(core.read_certificate(&purposes, digest)))
    }

    /// Read the original retained artifact under current whole-book authority.
    /// This supports every report family without substituting a nested source.
    /// Storage integrity alone is not a historical replay verdict.
    pub fn read_report_artifact(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        digest: &[u8; 32],
    ) -> Outcome<crate::ReportArtifact> {
        let purposes = self.purposes();
        with_store!(&self.store, core => self.runtime.block_on(core.read_report_artifact(
            &purposes, principal, capability, digest
        )))
    }

    /// Replay and retain an entire original artifact with current read/produce
    /// authority. Cash and reconciliation families require independent inputs
    /// through `retain_report_artifact_for`. Exact retries publish nothing.
    pub fn retain_report_artifact(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        bytes: &[u8],
        expected_digest: Option<&[u8; 32]>,
    ) -> Outcome<crate::RetainedCertificate> {
        self.retain_report_artifact_for(
            principal,
            capability,
            bytes,
            expected_digest,
            crate::ReportArtifactExpectation::AsSupplied,
        )
    }

    /// Retain an artifact only after its full family-specific replay agrees
    /// with the recipient's independent fixed scope and accounting definitions.
    pub fn retain_report_artifact_for(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        bytes: &[u8],
        expected_digest: Option<&[u8; 32]>,
        expected: crate::ReportArtifactExpectation<'_>,
    ) -> Outcome<crate::RetainedCertificate> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.retain_report_artifact_for(
            &purposes, principal, capability, bytes, expected_digest, expected
        )))
    }

    /// Keep a scenario diff [`Book::retain_scenario_diff`] has just replayed.
    pub(crate) fn retain_replayed_scenario_diff(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::ScenarioDiffCertificate,
        verified_at: CommitSeq,
    ) -> Outcome<crate::RetainedCertificate> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.retain_replayed_scenario_diff(
            &purposes, principal, capability, certificate, verified_at
        )))
    }

    pub(crate) fn retain_replayed_draft_diff(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::DraftDiffCertificate,
        verified_at: CommitSeq,
    ) -> Outcome<crate::RetainedCertificate> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.retain_replayed_draft_diff(
            &purposes, principal, capability, certificate, verified_at
        )))
    }

    pub(crate) fn retain_replayed_close_run_rehearsal(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::CloseRunRehearsalCertificate,
        verified_at: CommitSeq,
    ) -> Outcome<crate::RetainedCertificate> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.retain_replayed_close_run_rehearsal(
            &purposes, principal, capability, certificate, verified_at
        )))
    }

    /// Resolve a retained artifact and replay the full original computation
    /// without changing its historical coordinate or accepting saved authority.
    pub fn replay_retained_report_artifact(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        digest: &[u8; 32],
        expected: crate::ReportArtifactExpectation<'_>,
    ) -> Outcome<crate::ReplayedReportArtifact> {
        let purposes = self.purposes();
        with_store!(&self.store, core => self.runtime.block_on(core.replay_retained_report_artifact(
            &purposes, principal, capability, digest, expected
        )))
    }

    /// Replay a retained artifact from a cold book under current authority.
    pub fn replay_retained_report_artifact_with_history(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        digest: &[u8; 32],
        expected: crate::ReportArtifactExpectation<'_>,
    ) -> Outcome<crate::ReplayedReportArtifact> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.replay_retained_report_artifact_with_history(
            &purposes, principal, capability, digest, expected
        )))
    }

    /// Materialize a period's registers from a fresh fold.
    pub fn materialize_registers(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        period_code: &str,
    ) -> Outcome<(Fold, CommitSeq)> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.materialize_registers(&purposes, principal, capability, period_code)))
    }

    /// [`Book::materialize_registers`] for each period, in order, reading
    /// the book once for all of them where that is exact; the results stop
    /// after the first error, as a loop over the periods stops.
    pub fn materialize_registers_each(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        period_codes: &[&str],
    ) -> Outcome<Vec<Result<(Fold, CommitSeq), BookError>>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.materialize_registers_each(&purposes, principal, capability, period_codes)))
    }

    /// Refold a period and compare it to its stored registers (`fa verify registers`).
    pub fn verify_registers(&self, period_code: &str) -> Result<Verification, BookError> {
        with_store!(&self.store, core => core.verify_registers(&self.purposes(), period_code))
    }

    /// [`Book::verify_registers`] for each period, in order, reading the
    /// book once for all of them; the results stop after the first error,
    /// as a loop over the periods stops.
    pub fn verify_registers_each(
        &self,
        period_codes: &[&str],
    ) -> Result<Vec<Result<Verification, BookError>>, BookError> {
        with_store!(&self.store, core => core.verify_registers_each(&self.purposes(), period_codes))
    }

    /// Prove one period's per-legal-entity register against the journal
    /// at the head (FA-INV-01 `per-entity`; see
    /// [`fa_registers::verify_entities`]).
    pub fn verify_entities(
        &self,
        period_code: &str,
    ) -> Result<fa_registers::EntityVerification, BookError> {
        with_store!(&self.store, core => core.verify_entities(&self.purposes(), period_code))
    }

    /// Incrementally maintain native posted/pending period registers from
    /// committed Entry payloads. Cells and the consumed cursor publish in
    /// one commit. A retired delta cursor rebuilds from the journal; detected
    /// cache drift is an error requiring an explicit rebuild.
    pub fn advance_registers(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        period_code: &str,
    ) -> Outcome<fa_registers::Advance> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.advance_registers(&purposes, principal, capability, period_code)))
    }

    /// Maintain exact functional-currency period activity, separated by legal
    /// entity, under the same authority as native register maintenance. This
    /// projection is optional; certified reports retain independent replay.
    pub fn advance_functional_registers(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        period_code: &str,
    ) -> Outcome<fa_registers::functional_maintainer::Advance> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.advance_functional_registers(
            &purposes, principal, capability, period_code
        )))
    }

    /// Explicitly rebuild the optional functional activity projection from
    /// the authoritative journal. No accounting entry is changed.
    pub fn rebuild_functional_registers(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        period_code: &str,
    ) -> Outcome<fa_registers::functional_maintainer::Advance> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.rebuild_functional_registers(
            &purposes, principal, capability, period_code
        )))
    }

    /// Independently refold the prefix claimed by a functional snapshot. An
    /// absent cache makes no verification claim; this never repairs one.
    pub fn verify_functional_registers(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        period_code: &str,
        known_at: Option<CommitSeq>,
    ) -> Outcome<fa_registers::functional_maintainer::Verification> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.verify_functional_registers(
            &purposes, principal, capability, period_code, known_at
        )))
    }

    /// Independently verify selected functional snapshots at one observation,
    /// sharing Entry currentness reads without publishing or repairing caches.
    pub fn verify_functional_registers_each(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        periods: &[&str],
        known_at: Option<CommitSeq>,
    ) -> Outcome<Vec<fa_registers::functional_maintainer::Verification>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.verify_functional_registers_each(
            &purposes, principal, capability, periods, known_at
        )))
    }

    /// [`Book::advance_registers`] under the caller's serving context. Timed
    /// maintenance awaits the existing native publication without starting a
    /// nested runtime or replacing the serving region's cancellation/budget.
    pub async fn advance_registers_with(
        &mut self,
        cx: &Cx,
        principal: VId,
        capability: &fa_policy::Capability,
        period_code: &str,
    ) -> Outcome<fa_registers::Advance> {
        let purposes = PurposeContexts::narrow_runtime_root(cx);
        with_store!(&mut self.store, core => core.advance_registers(
            &purposes, principal, capability, period_code
        ).await)
    }

    /// [`Book::advance_functional_registers`] under the caller's serving
    /// context, preserving its cancellation and budget without a nested runtime.
    pub async fn advance_functional_registers_with(
        &mut self,
        cx: &Cx,
        principal: VId,
        capability: &fa_policy::Capability,
        period_code: &str,
    ) -> Outcome<fa_registers::functional_maintainer::Advance> {
        let purposes = PurposeContexts::narrow_runtime_root(cx);
        with_store!(&mut self.store, core => core.advance_functional_registers(
            &purposes, principal, capability, period_code
        ).await)
    }

    /// Replace native posted/pending period registers and their maintenance
    /// cursor by a fresh journal fold, atomically. Authoritative objects are
    /// never changed. Reports continue to use their independent literal fold.
    pub fn rebuild_registers(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        period_code: &str,
    ) -> Outcome<fa_registers::Advance> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.rebuild_registers(&purposes, principal, capability, period_code)))
    }

    /// [`Book::rebuild_registers`] for each period, in order, reading the
    /// book once for all of them where that is exact; the results stop after
    /// the first error, as a loop over the periods stops.
    pub fn rebuild_registers_each(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        period_codes: &[&str],
    ) -> Outcome<Vec<Result<fa_registers::Advance, BookError>>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.rebuild_registers_each(&purposes, principal, capability, period_codes)))
    }

    /// The public key this book's transparency checkpoints are signed with
    /// (Ed25519, plan §13.2). An outsider is given it out of band and
    /// passes it to `fa_verify::verify_checkpoint`.
    #[must_use]
    pub fn checkpoint_public_key(&self) -> [u8; 32] {
        with_store!(&self.store, core => core.checkpoint_public_key())
    }

    /// Publish an accumulator state for this book's entry prefix and the
    /// transparency checkpoint beside it, signed with the book's key.
    /// `witness` authorizes publication, not changing its recomputed contents.
    /// Admission precedes storage observation; Agent profiles cannot publish
    /// on trunk. Expiry is checked at the single-writer admission frontier.
    pub fn checkpoint(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_notary::Checkpointed> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.checkpoint(&purposes, principal, capability)))
    }

    /// Recompute every accumulator state from its journal prefix, and every
    /// checkpoint from the same prefix and the book's key under current
    /// whole-book `Read` authority. The result verifies entry prefixes and the
    /// book's own checkpoint signatures, not witnesses or document-receipt claims.
    pub fn verify_accumulator(
        &self,
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_notary::AccumulatorVerification> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.verify_accumulator(&scope.purposes))?,
        ))
    }

    /// Verify the accumulator after loading only the retained delta interval
    /// needed to share a journal observation across its checkpoints. Current
    /// whole-book Read and Verify authority admit that loading. No journal
    /// commit is published; unavailable history retains literal verification.
    pub fn verify_accumulator_with_history(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_notary::AccumulatorVerification> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.verify_accumulator_with_history(&purposes, principal, capability)
        ))
    }

    /// Every journaled accumulator state, newest first, following each
    /// state's `prev_state_oid` (plan §13.2; `fa checkpoint list`). This
    /// reads the chain as recorded and recomputes nothing: a link it cannot
    /// follow is an error here, and [`Book::verify_accumulator`] is the
    /// check that recomputes each state from the journal.
    pub fn checkpoints(
        &self,
        capability: &fa_policy::Capability,
    ) -> Outcome<Vec<fa_notary::StoredState>> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.checkpoints(&scope.purposes))?,
        ))
    }

    /// Export a raw Notary proof or 80-byte checkpoint for the independent
    /// `fa-verify` program. The holder must have current read and produce
    /// authority for this book. The selected checkpoint is recomputed from
    /// retained journal history; no new checkpoint or other write occurs.
    /// Outsiders establish trust in the unsigned checkpoint separately.
    pub fn export_proof(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: crate::ProofRequest,
    ) -> Outcome<crate::ProofArtifact> {
        with_store!(&self.store, core => core.export_proof(&self.purposes(), principal, capability, request))
    }

    /// The sorted, distinct account/unit cells of every migration chunk at
    /// `state` through `effective_through`, optionally restricted to legs on
    /// `account`. Open and abandoned runs remain candidates: the resulting
    /// balance proofs decide their visibility, not the extract's row filter.
    /// This observes and authenticates the whole checkpoint prefix, so it
    /// requires current whole-book read and produce authority even for one
    /// account. No write occurs, and the requests are bounded by the bundle
    /// balance limit. Pass them to [`Book::produce_bundle`] at the same state;
    /// these requests alone are not a proof of any chunk's visibility.
    pub fn migration_balance_requests(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: fa_model::Oid,
        account: Option<VId>,
        effective_through: DateDay,
    ) -> Outcome<Vec<fa_notary::BalanceRequest>> {
        with_store!(&self.store, core => core.migration_balance_requests(
            &self.purposes(), principal, capability, state, account, effective_through
        ))
    }

    /// Export the complete record-bearing suffix from the recorded state
    /// the recipient retained to a later one (default: the latest), under
    /// current read and produce authority, as [`crate::SuffixArtifact`]:
    /// every appended record is disclosed, controls and evidence records
    /// included. Export never mutates the book.
    pub fn export_suffix(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: crate::SuffixRequest,
    ) -> Outcome<crate::SuffixArtifact> {
        with_store!(&self.store, core => core.export_suffix(&self.purposes(), principal, capability, request))
    }

    /// Cosign the recorded state `state` (default: the latest) with a
    /// witness's key (plan §13.5, fa-qtfd): the state's signed checkpoint
    /// with the witness's signature added, an attestation that this root was
    /// observed, never a statement about the ledger's content. The holder
    /// needs current read and witness authority. Given `previous`, the
    /// cosigned checkpoint this witness key produced last, the book must
    /// prove that this state extends it (an outsider re-checks that with
    /// `fa-verify consistency`); a rollback or rewritten history is refused
    /// (`NOT_EXTENDED`) and nothing is signed. With `onto`, the signature is
    /// added to that already-cosigned checkpoint of the same state. Nothing
    /// is written to the book.
    pub fn witness_checkpoint(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        witness: &fa_notary::SigningKey,
        request: crate::WitnessRequest<'_>,
    ) -> Outcome<crate::Witnessed> {
        with_store!(&self.store, core => core.witness_checkpoint(
            &self.purposes(), principal, capability, witness, request,
        ))
    }

    /// Load immutable source/review birth prefixes needed even by a HEAD
    /// external-feed report after a persisted book is reopened at a checkpoint.
    pub fn prepare_external_feed_history(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        known_at: Option<CommitSeq>,
    ) -> Outcome<()> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.prepare_external_feed_history(
            &purposes, principal, capability, known_at,
        )))
    }

    /// Reconcile every reviewed batch of a named external feed against all
    /// activity on its selected control account, retaining unmatched leg refs.
    pub fn reconcile_external_feed(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::ExternalFeedRequest,
    ) -> Outcome<crate::ExternalFeedReconciliation> {
        let purposes = self.purposes();
        with_store!(&self.store, core => core.reconcile_external_feed(
            &purposes, principal, capability, request,
        ))
    }

    /// Bind a whole-feed reconciliation to its fixed historical source and
    /// independently selected control account and effective cutoff.
    pub fn certify_external_feed(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::ExternalFeedRequest,
    ) -> Outcome<crate::CertifiedExternalFeed> {
        let purposes = self.purposes();
        with_store!(&self.store, core => core.certify_external_feed(
            &purposes, principal, capability, request,
        ))
    }

    pub fn replay_external_feed(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::ExternalFeedCertificate,
        expected: &crate::ExternalFeedRequest,
    ) -> Outcome<crate::ExternalFeedReconciliation> {
        let purposes = self.purposes();
        with_store!(&self.store, core => core.replay_external_feed(
            &purposes, principal, capability, certificate, expected,
        ))
    }

    /// Recompute a certificate's selected scope at its original prefix and
    /// HEAD, attributing changes to later journal publications.
    pub fn external_feed_certificate_status(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::ExternalFeedCertificate,
    ) -> Outcome<crate::CertificateStatus> {
        let purposes = self.purposes();
        with_store!(&self.store, core => core.external_feed_certificate_status(
            &purposes, principal, capability, certificate,
        ))
    }

    /// Produce a portable native or dimension-filtered trial balance, statement
    /// open-item report or balance explanation for `fa-verify report`.
    /// Replays the certificate under current whole-book read/produce authority,
    /// then exports every payload in a signed checkpoint covering its prefix.
    /// Returns `None` if the selected recorded checkpoint is unavailable.
    /// Native statements carry authenticated registry inputs when the exact
    /// closure is available. Legacy bundles retain recipient-supplied unit
    /// premises and require the complete unit-ID list for verification.
    /// Open-item reports and balance explanations require the exact authenticated
    /// registry closure; they never fall back to an unbound accounting premise.
    /// Explanations additionally require their original retained reason-code
    /// epoch. Historical key-derived replacement identities in the selected
    /// prefix remain unsupported by the portable explanation interpreter.
    pub fn produce_report_bundle(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::ReportCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.produce_report_bundle(
            &purposes, principal, capability, state, certificate,
        )))
    }

    pub(crate) fn scenario_dimension_history_at(
        &self,
        fork_at: CommitSeq,
        selected_plans: &[fa_journal::PlannedIntent],
    ) -> Outcome<fa_notary::scenario::ScenarioDimensionHistory> {
        let purposes = self.purposes();
        with_store!(&self.store, core => core.scenario_dimension_history_at(
            &purposes, fork_at, selected_plans,
        ))
    }

    pub(crate) fn finish_scenario_math_bundle(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        prepared: crate::scenario::portable::PreparedScenarioMath,
    ) -> Outcome<ProducedBundle> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => core.finish_scenario_math_bundle(
            &purposes, principal, capability, prepared,
        ))
    }

    /// Export a summary trial balance for independent offline replay. The
    /// complete signed prefix and original registry closure authenticate its
    /// historical chart, leaf drilldown, selected roots and uncovered coverage.
    /// Requires current whole-book read/produce authority and returns `None`
    /// when the requested checkpoint is unavailable. Recipient pins bind the
    /// outer summary certificate, including its exact root selection.
    pub fn produce_summary_bundle(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::SummaryCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.produce_summary_bundle(
            &purposes, principal, capability, state, certificate,
        )))
    }

    /// Export a native or functional statement comparison for independent offline replay.
    /// Both historical statements, exact deltas and zero-balance chart mapping
    /// changes are bound by the original outer certificate. A complete signed
    /// prefix and shared original registry closure supply both source frontiers.
    /// Functional comparisons additionally carry the historical Book parameters
    /// and exact Rate evidence, independently selected and checked at each frontier.
    /// Requires current whole-book read/produce authority, appends nothing, and
    /// returns `None` when the requested checkpoint is unavailable. Cross-registry
    /// comparisons remain supported only by in-book replay.
    pub fn produce_statement_diff_bundle(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::StatementDiffCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.produce_statement_diff_bundle(
            &purposes, principal, capability, state, certificate,
        )))
    }

    /// Export every native statement publication for independent offline replay.
    /// One authenticated complete prefix and shared registry closure prove all
    /// intermediate sources, including zero-effect publications and entry links.
    /// Migration publications and legacy-ambiguous replacement identities remain
    /// explicit refusals; retained in-book replay supports their complete trace.
    pub fn produce_statement_trace_bundle(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::StatementTraceCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.produce_statement_trace_bundle(
            &purposes, principal, capability, state, certificate,
        )))
    }

    /// Produce a portable effective-date aging schedule for `fa-verify report`.
    /// Replays both the source OpenItems certificate and the historical cutoff
    /// under current whole-book read/produce authority. The complete signed
    /// prefix and exact registry closure allow a recipient to reconstruct the
    /// items, applications, age bands and separate debit/credit totals without
    /// the source book. The receipt binds the outer aging certificate.
    ///
    /// Ages are measured from posting effective dates, not contractual due
    /// dates. Sequence-selected trunk certificates are supported. Returns
    /// `None` if the selected recorded checkpoint is unavailable.
    pub fn produce_aging_bundle(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::AgingCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.produce_aging_bundle(
            &purposes, principal, capability, state, certificate,
        )))
    }

    /// Produce a portable lot schedule with a complete signed native prefix.
    /// Offline verification requires the recipient's independently expected
    /// base unit as well as the original account, prefix and cutoff. The bundle
    /// proves acquisitions, relief provenance and remaining quantities/costs;
    /// it makes no FIFO/LIFO, tax-treatment or disposal-admission claim.
    pub fn produce_lots_bundle(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::LotsCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.produce_lots_bundle(
            &purposes, principal, capability, state, certificate,
        )))
    }

    /// Produce a signed complete-prefix bundle for independent reproduction of
    /// jet.round_amounts v1. The outer procedure certificate binds its exact
    /// parameters, findings, work and decision card; the original native,
    /// procedure and SoD registries accompany it. Current whole-book read and
    /// produce authority are required. Effective cutoffs, input handles and
    /// other procedure profiles are explicitly unsupported by this version.
    /// Returns `None` when the requested checkpoint is unavailable.
    pub fn produce_procedure_report_bundle(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::ProcedureCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.produce_procedure_report_bundle(
            &purposes, principal, capability, state, certificate,
        )))
    }

    /// Produce a portable contractual-maturity aging report. The complete
    /// signed prefix retains original terms and application history so an
    /// independent verifier can reconstruct scheduled and unscheduled amounts.
    pub fn produce_due_date_aging_bundle(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::DueDateAgingCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.produce_due_date_aging_bundle(
            &purposes, principal, capability, state, certificate,
        )))
    }

    /// Produce a portable account lead schedule for `fa-verify report`.
    /// Replays the complete roll-forward at its historical recorded prefix
    /// under current whole-book read/produce authority. The signed complete
    /// prefix and exact four-registry closure let a recipient reconstruct
    /// opening balances, every posted movement and closing balances; even
    /// offsetting movements remain independently checkable. The outer
    /// roll-forward certificate is preserved and bound by the signed receipt.
    /// Sequence-selected trunk certificates are supported. Returns `None`
    /// when the selected recorded checkpoint is unavailable.
    pub fn produce_roll_forward_bundle(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::RollForwardCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.produce_roll_forward_bundle(
            &purposes, principal, capability, state, certificate,
        )))
    }

    /// Produce classified direct cash flow for independent `fa-verify report`
    /// recomputation. The bundle carries every original selected cash movement
    /// and the exact four-document historical registry closure. Current
    /// whole-book read/produce authority is checked before observing history;
    /// the receipt binds the outer classification certificate, not merely its
    /// roll-forward source. Returns `None` when its checkpoint is unavailable.
    pub fn produce_cash_flow_bundle(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::CashFlowCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.produce_cash_flow_bundle(
            &purposes, principal, capability, state, certificate,
        )))
    }

    /// Produce a portable Statement of Changes in Equity. The complete signed
    /// journal and historical registry closure let an outsider recompute the
    /// entire equity/income chart, owner movements and closing-transfer identity.
    /// Current whole-book read/produce authority precedes history observation;
    /// the receipt binds the original outer certificate and its role choices.
    pub fn produce_equity_roll_forward_bundle(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::EquityRollForwardCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.produce_equity_roll_forward_bundle(
            &purposes, principal, capability, state, certificate,
        )))
    }

    /// Export both original equity sources and their exact comparison against
    /// the caller's independently retained fixed question.
    pub fn produce_equity_roll_forward_diff_bundle(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::EquityRollForwardDiffCertificate,
        expected: &crate::EquityRollForwardDiffRequest,
    ) -> Outcome<Option<ProducedBundle>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.produce_equity_roll_forward_diff_bundle(
            &purposes, principal, capability, state, certificate, expected,
        )))
    }

    /// Produce policy-classified direct cash flow for offline recomputation.
    /// Native replay derives each classification from complete original
    /// counterpart entries; the signed outer artifact preserves every policy
    /// rule, override and decision basis. Current whole-book read/produce
    /// authority and the exact historical registry closure are mandatory.
    /// Policy choices are retained inputs, not journaled approval or activation.
    /// Returns `None` when the selected checkpoint is unavailable.
    pub fn produce_cash_flow_policy_bundle(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::cash_flow_policy::CashFlowPolicyCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.produce_cash_flow_policy_bundle(
            &purposes, principal, capability, state, certificate,
        )))
    }

    /// Export exact original cash-leg partitions for independent verification.
    /// Current whole-book read and produce authority precede source access.
    /// The recipient independently selects the fixed native request and full
    /// definition, including portions and reasons; the original outer digest
    /// identifies that complete claim. Returns `None` for an absent checkpoint.
    pub fn produce_split_cash_flow_bundle(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::cash_flow_split::CashFlowSplitCertificate,
        expected: &crate::RollForwardRequest,
        expected_definition: &crate::cash_flow_split::CashFlowSplitDefinition,
    ) -> Outcome<Option<ProducedBundle>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.produce_split_cash_flow_bundle(
            &purposes, principal, capability, state, certificate, expected, expected_definition,
        )))
    }

    /// Export an indirect earnings-to-cash workpaper for independent replay of
    /// its original income, non-cash legs and explicit, policy or split cash
    /// basis. The whole prefix is confidential and requires current whole-book
    /// read and produce authority. `expected` must be independently retained;
    /// the supplied artifact cannot choose its own question. Export appends
    /// nothing and returns `None` for an absent checkpoint.
    pub fn produce_indirect_cash_flow_bundle(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::IndirectCashFlowCertificate,
        expected: &crate::IndirectCashFlowRequest,
    ) -> Outcome<Option<ProducedBundle>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.produce_indirect_cash_flow_bundle(
            &purposes, principal, capability, state, certificate, expected,
        )))
    }

    /// Export an aging-to-control reconciliation under current whole-book
    /// read and produce authority. The original aging and AsOf trial-balance
    /// certificates share one signed, complete journal prefix and original
    /// registry closure. Recipients can recompute every open, posted, pending
    /// and difference cell without the source book.
    ///
    /// `expected` is the recipient's independently selected account, civil
    /// cutoff, fixed recorded sequence and age bands; HEAD is not an expectation.
    /// The outer reconciliation digest identifies the delivered claim. Export
    /// appends nothing and returns `None` when the selected checkpoint is absent.
    pub fn produce_aging_reconciliation_bundle(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::AgingReconciliationCertificate,
        expected: &crate::AgingReconciliationRequest,
    ) -> Outcome<Option<ProducedBundle>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.produce_aging_reconciliation_bundle(
                &purposes, principal, capability, state, certificate, expected,
            )
        ))
    }

    /// Export historical portfolio coverage and per-account aging/control
    /// comparisons under current whole-book read and produce authority. The
    /// recipient's independently selected scope, cutoff, fixed recorded prefix
    /// and age bands must match before any complete source closure is exported.
    pub fn produce_aging_portfolio_bundle(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::aging::portfolio::AgingPortfolioCertificate,
        expected: &crate::aging::portfolio::AgingPortfolioRequest,
    ) -> Outcome<Option<ProducedBundle>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.produce_aging_portfolio_bundle(
                &purposes, principal, capability, state, certificate, expected,
            )
        ))
    }

    /// Export contractual-aging reconciliation under current whole-book read
    /// and produce authority, bound to an independently fixed request.
    pub fn produce_due_date_aging_reconciliation_bundle(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::DueDateAgingReconciliationCertificate,
        expected: &crate::AgingReconciliationRequest,
    ) -> Outcome<Option<ProducedBundle>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.produce_due_date_aging_reconciliation_bundle(
                &purposes, principal, capability, state, certificate, expected,
            )
        ))
    }

    /// Export an original native AR/AP reconciliation for independent replay.
    /// Current whole-book Read and Produce authority are required. `expected`
    /// supplies the recipient's exact code, control account, civil cutoff and
    /// fixed recorded prefix; the outer certificate and both registry closures
    /// remain unchanged. Returns `None` if the selected checkpoint is absent.
    pub fn produce_native_subledger_bundle(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::NativeSubledgerCertificate,
        expected: &crate::NativeSubledgerRequest,
    ) -> Outcome<Option<ProducedBundle>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.produce_native_subledger_bundle(
                &purposes, principal, capability, state, certificate, expected,
            )
        ))
    }

    /// Export reviewed external detail and the complete control-account fold
    /// at the original recorded prefix. `expected` must independently fix the
    /// feed, control account, civil cutoff and recorded sequence. Current Read
    /// and Produce authority is checked before observing source evidence.
    pub fn produce_external_feed_bundle(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::ExternalFeedCertificate,
        expected: &crate::ExternalFeedRequest,
    ) -> Outcome<Option<ProducedBundle>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.produce_external_feed_bundle(
                &purposes, principal, capability, state, certificate, expected,
            )
        ))
    }

    /// Produce an evidence bundle (plan §13.2) and its detached production
    /// receipt. The bundle is produced against the journaled state `state`
    /// (default: the latest), whose checkpoint is recomputed from the
    /// journal and the book's key first; it is a pure function of the
    /// request and that checkpoint, so producing it again gives the same
    /// bytes. The receipt records `principal`, the recorded sequence the
    /// production was admitted at and `capability`'s commitment, signed
    /// with the book's key. `produce` authorizes the production, and
    /// admission (current, not revoked) precedes every read of the journal.
    /// Each cited document is read as `capability` may see it
    /// ([`Book::read_document_for`], decided before any read of its bytes):
    /// a document it sees only as a redacted view gets a stub without bytes,
    /// and inlining one is refused (FA-REF-128). `None` when the book has no
    /// published state to produce against (publish one with
    /// [`Book::checkpoint`]) or `state` is not on the chain.
    pub fn produce_bundle(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        request: &fa_notary::BundleRequest,
    ) -> Outcome<Option<ProducedBundle>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.produce_bundle(
            &purposes, principal, capability, state, request,
        )))
    }

    /// Open items (plan §5.7): every leg of a live posted entry, optionally
    /// on one account, with its applications and open amount.
    pub fn open_items(
        &self,
        account: Option<VId>,
        known_at: Option<CommitSeq>,
    ) -> Result<Vec<OpenItem>, BookError> {
        with_store!(&self.store, core => core.open_items(&self.purposes(), account, known_at))
    }

    /// Fold open items together with the account metadata visible at the same
    /// sequence. The resolved coordinate and optional account filter are part
    /// of the report, so historical rendering never consults today's chart.
    pub fn open_items_report(
        &self,
        account: Option<VId>,
        known_at: Option<CommitSeq>,
    ) -> Result<crate::OpenItemsReport, BookError> {
        with_store!(&self.store, core => core.open_items_report(&self.purposes(), account, known_at))
    }

    /// Fold cost-basis lots and `RELIEVES {quantity, cost}` edges for an `AnyUnit` account (plan §6.5, `fa-2ly`).
    pub fn lots(
        &self,
        account: VId,
        effective_through: Option<DateDay>,
        known_at: Option<CommitSeq>,
    ) -> Result<fa_registers::LotsReport, BookError> {
        with_store!(&self.store, core => core.lots(&self.purposes(), account, effective_through, known_at))
    }

    /// Read complete selected general-ledger detail at one retained prefix.
    /// This synchronous adapter delegates to the same AsyncBook implementation
    /// used by lab and embedded callers; no alternate report semantics exist.
    pub fn general_ledger(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::RollForwardRequest,
    ) -> Outcome<crate::GeneralLedger> {
        with_store!(&self.store, core => core.general_ledger(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Certify the native retained-history source before deriving ledger detail.
    /// The returned source certificate is the existing roll-forward certificate,
    /// not a second certificate format.
    pub fn certify_general_ledger(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::RollForwardRequest,
    ) -> Outcome<crate::general_ledger::CertifiedGeneralLedger> {
        with_store!(&self.store, core => core.certify_general_ledger(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Replay a certified ledger only after binding it to an independently
    /// supplied expected request under current read authority.
    pub fn replay_general_ledger(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        source: &crate::roll_forward::RollForwardCertificate,
        expected: &crate::RollForwardRequest,
    ) -> Outcome<crate::GeneralLedger> {
        with_store!(&self.store, core => core.replay_general_ledger(
            &self.purposes(), principal, capability, source, expected
        ))
    }

    /// Render the selected ledger as bounded JSONL after replaying the complete
    /// native source certificate. Produce authority is required by the async core.
    pub fn general_ledger_jsonl(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        source: &crate::roll_forward::RollForwardCertificate,
        expected: &crate::RollForwardRequest,
    ) -> Outcome<String> {
        with_store!(&self.store, core => core.general_ledger_jsonl(
            &self.purposes(), principal, capability, source, expected
        ))
    }

    /// Selected cash detail as bounded JSONL, only after replaying the
    /// certificate against the independently expected request and definition.
    pub fn cash_flow_jsonl(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::CashFlowCertificate,
        expected: &crate::RollForwardRequest,
        expected_definition: &crate::CashFlowDefinition,
    ) -> Outcome<String> {
        with_store!(&self.store, core => core.cash_flow_jsonl(
            &self.purposes(), principal, capability, certificate, expected, expected_definition
        ))
    }

    /// The aging workpaper plus control rows and conclusion, as bounded JSONL,
    /// only after both sources replay against the expected question.
    pub fn effective_date_aging_reconciliation_jsonl(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::AgingReconciliationCertificate,
        expected: &crate::AgingReconciliationRequest,
    ) -> Outcome<String> {
        with_store!(&self.store, core => core.effective_date_aging_reconciliation_jsonl(
            &self.purposes(), principal, capability, certificate, expected
        ))
    }

    /// Complete selected-account portfolio detail as bounded JSONL, only after
    /// both sources, scope and coverage replay against the expected request.
    pub fn aging_portfolio_jsonl(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::aging::portfolio::AgingPortfolioCertificate,
        expected: &crate::aging::portfolio::AgingPortfolioRequest,
    ) -> Outcome<String> {
        with_store!(&self.store, core => core.aging_portfolio_jsonl(
            &self.purposes(), principal, capability, certificate, expected
        ))
    }

    /// Replay an aging certificate only for the recipient's own fixed question:
    /// account (or the whole book), cutoff, recorded sequence and buckets.
    pub fn replay_effective_date_aging_for(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::AgingCertificate,
        expected: &crate::AgingRequest,
    ) -> Outcome<crate::EffectiveDateAging> {
        with_store!(&self.store, core => core.replay_effective_date_aging_for(
            &self.purposes(), principal, capability, certificate, expected
        ))
    }

    /// The aging workpaper as bounded JSONL, only after the recipient-bound replay.
    pub fn effective_date_aging_jsonl(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::AgingCertificate,
        expected: &crate::AgingRequest,
    ) -> Outcome<String> {
        with_store!(&self.store, core => core.effective_date_aging_jsonl(
            &self.purposes(), principal, capability, certificate, expected
        ))
    }

    /// Contractual due-date aging as bounded JSONL after recipient-bound replay.
    /// Scheduled installments and unscheduled obligations remain distinct.
    pub fn due_date_aging_jsonl(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::DueDateAgingCertificate,
        expected: &crate::AgingRequest,
    ) -> Outcome<String> {
        with_store!(&self.store, core => core.due_date_aging_jsonl(
            &self.purposes(), principal, capability, certificate, expected
        ))
    }

    /// A statement trace as bounded JSONL, only after every source and link replays.
    pub fn statement_trace_jsonl(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::StatementTraceCertificate,
    ) -> Outcome<String> {
        with_store!(&self.store, core => core.statement_trace_jsonl(
            &self.purposes(), principal, capability, certificate
        ))
    }

    /// A statement comparison's bounded review package (JSONL and Markdown),
    /// only after the comparison and both of its sources replay.
    pub fn statement_diff_workpaper(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::StatementDiffCertificate,
    ) -> Outcome<crate::StatementDiffWorkpaper> {
        with_store!(&self.store, core => core.statement_diff_workpaper(
            &self.purposes(), principal, capability, certificate
        ))
    }

    /// Produce a historical account lead schedule under current whole-book read authority.
    pub fn roll_forward(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::RollForwardRequest,
    ) -> Outcome<crate::RollForward> {
        with_store!(&self.store, core => core.roll_forward(
            &self.purposes(), principal, capability, request
        ))
    }

    /// The Statement of Changes in Equity over the equity, revenue and expense lead schedule at one recorded prefix.
    pub fn equity_roll_forward(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::EquityRollForwardRequest,
    ) -> Outcome<crate::EquityRollForwardReport> {
        with_store!(&self.store, core => core.equity_roll_forward(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Certify the complete equity statement and its explicit classification roles.
    pub fn certify_equity_roll_forward(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::EquityRollForwardRequest,
    ) -> Outcome<crate::CertifiedEquityRollForward> {
        with_store!(&self.store, core => core.certify_equity_roll_forward(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Replay only the independently expected equity scope and classification.
    pub fn replay_equity_roll_forward(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::EquityRollForwardCertificate,
        expected: &crate::EquityRollForwardRequest,
    ) -> Outcome<crate::EquityRollForwardReport> {
        with_store!(&self.store, core => core.replay_equity_roll_forward(
            &self.purposes(), principal, capability, certificate, expected
        ))
    }

    /// Read exact changes between two original equity certificates under
    /// current authority and an independently selected common question.
    pub fn diff_equity_roll_forward_certificates(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        before: &crate::EquityRollForwardCertificate,
        after: &crate::EquityRollForwardCertificate,
        expected: &crate::EquityRollForwardDiffRequest,
    ) -> Outcome<crate::EquityRollForwardDiff> {
        with_store!(&self.store, core => core.diff_equity_roll_forward_certificates(
            &self.purposes(), principal, capability, before, after, expected
        ))
    }

    /// Certify all fifteen equity row deltas, preserving the original source
    /// certificates and their complete movement/case provenance.
    pub fn compare_equity_roll_forward_certificates(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        before: &crate::EquityRollForwardCertificate,
        after: &crate::EquityRollForwardCertificate,
        expected: &crate::EquityRollForwardDiffRequest,
    ) -> Outcome<crate::CertifiedEquityRollForwardDiff> {
        with_store!(&self.store, core => core.compare_equity_roll_forward_certificates(
            &self.purposes(), principal, capability, before, after, expected
        ))
    }

    /// Replay both original v2 equity sources and the signed comparison against
    /// independent dates, units, owner-account roles and fixed frontiers.
    pub fn replay_equity_roll_forward_diff(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::EquityRollForwardDiffCertificate,
        expected: &crate::EquityRollForwardDiffRequest,
    ) -> Outcome<crate::EquityRollForwardDiff> {
        with_store!(&self.store, core => core.replay_equity_roll_forward_diff(
            &self.purposes(), principal, capability, certificate, expected
        ))
    }

    /// Certify an exact lead schedule against its native chart, journal, migration and registry closure.
    pub fn certify_roll_forward(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::RollForwardRequest,
    ) -> Outcome<crate::CertifiedRollForward> {
        with_store!(&self.store, core => core.certify_roll_forward(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Replay a certified roll-forward at its original prefix under current read authority.
    pub fn replay_roll_forward(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::RollForwardCertificate,
    ) -> Outcome<crate::RollForward> {
        with_store!(&self.store, core => core.replay_roll_forward(
            &self.purposes(), principal, capability, certificate
        ))
    }

    /// Replay a certified roll-forward only after binding it to an
    /// independently supplied expected request with a fixed prefix.
    pub fn replay_roll_forward_for(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::RollForwardCertificate,
        expected: &crate::RollForwardRequest,
    ) -> Outcome<crate::RollForward> {
        with_store!(&self.store, core => core.replay_roll_forward_for(
            &self.purposes(), principal, capability, certificate, expected
        ))
    }

    /// The lead schedule as bounded JSONL, only after the certificate replays
    /// against the expected request. Produce authority is required by the core.
    pub fn roll_forward_jsonl(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::RollForwardCertificate,
        expected: &crate::RollForwardRequest,
    ) -> Outcome<String> {
        with_store!(&self.store, core => core.roll_forward_jsonl(
            &self.purposes(), principal, capability, certificate, expected
        ))
    }

    /// Fold open items through an inclusive civil date at one known-at frontier.
    pub fn open_items_as_of(
        &self,
        account: Option<VId>,
        effective_through: DateDay,
        known_at: Option<CommitSeq>,
    ) -> Result<crate::OpenItemSnapshot, BookError> {
        with_store!(&self.store, core => core.open_items_as_of(
            &self.purposes(), account, effective_through, known_at
        ))
    }

    /// Group historical open amounts into explicit age bands by effective date.
    pub fn effective_date_aging(
        &self,
        account: Option<VId>,
        effective_through: DateDay,
        known_at: Option<CommitSeq>,
        buckets: &crate::AgingBuckets,
    ) -> Result<crate::EffectiveDateAging, BookError> {
        with_store!(&self.store, core => core.effective_date_aging(
            &self.purposes(), account, effective_through, known_at, buckets
        ))
    }

    /// Group historical open amounts by days past their journaled due dates
    /// ([`AsyncBook::due_date_aging`](crate::AsyncBook::due_date_aging)).
    pub fn due_date_aging(
        &self,
        account: Option<VId>,
        effective_through: DateDay,
        known_at: Option<CommitSeq>,
        buckets: &crate::AgingBuckets,
    ) -> Result<crate::DueDateAging, BookError> {
        with_store!(&self.store, core => core.due_date_aging(
            &self.purposes(), account, effective_through, known_at, buckets
        ))
    }

    /// Certify contractual due-date aging under current read+produce authority.
    pub fn certify_due_date_aging(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::AgingRequest,
    ) -> Outcome<crate::CertifiedDueDateAging> {
        with_store!(&self.store, core => core.certify_due_date_aging(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Age a retained OpenItems prefix using only its journaled maturity terms.
    pub fn certify_due_date_aging_from_source(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        source: &crate::ReportCertificate,
        effective_through: DateDay,
        buckets: &crate::AgingBuckets,
    ) -> Outcome<crate::CertifiedDueDateAging> {
        with_store!(&self.store, core => core.certify_due_date_aging_from_source(
            &self.purposes(), principal, capability, source, effective_through, buckets
        ))
    }

    /// Replay every installment and unscheduled item at the retained prefix.
    pub fn replay_due_date_aging(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::DueDateAgingCertificate,
    ) -> Outcome<crate::DueDateAging> {
        with_store!(&self.store, core => core.replay_due_date_aging(
            &self.purposes(), principal, capability, certificate
        ))
    }

    /// Replay due-date aging against an independently selected fixed question.
    pub fn replay_due_date_aging_for(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::DueDateAgingCertificate,
        expected: &crate::AgingRequest,
    ) -> Outcome<crate::DueDateAging> {
        with_store!(&self.store, core => core.replay_due_date_aging_for(
            &self.purposes(), principal, capability, certificate, expected
        ))
    }

    /// Certify a complete native-cost lot schedule at one retained prefix.
    /// The initial certified profile admits one quantity/cost pair per acquisition.
    pub fn certify_lots(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::LotsRequest,
    ) -> Outcome<crate::CertifiedLots> {
        with_store!(&self.store, core => core.certify_lots(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Certify from an exact retained OpenItems source without advancing its prefix.
    pub fn certify_lots_from_source(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        source: &crate::ReportCertificate,
        effective_through: Option<DateDay>,
    ) -> Outcome<crate::CertifiedLots> {
        with_store!(&self.store, core => core.certify_lots_from_source(
            &self.purposes(), principal, capability, source, effective_through
        ))
    }

    /// Replay a certified lot schedule against the book's historical base unit.
    pub fn replay_lots(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::LotsCertificate,
    ) -> Outcome<crate::LotsReport> {
        with_store!(&self.store, core => core.replay_lots(
            &self.purposes(), principal, capability, certificate
        ))
    }

    /// Replay against a recipient-selected account, fixed prefix and civil cutoff.
    pub fn replay_lots_for(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::LotsCertificate,
        expected: &crate::LotsRequest,
    ) -> Outcome<crate::LotsReport> {
        with_store!(&self.store, core => core.replay_lots_for(
            &self.purposes(), principal, capability, certificate, expected
        ))
    }

    /// Certify one explicit effective-date aging request under current read+produce authority.
    pub fn certify_effective_date_aging(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::AgingRequest,
    ) -> Outcome<crate::CertifiedAging> {
        with_store!(&self.store, core => core.certify_effective_date_aging(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Age a retained OpenItems certificate at its own prefix, keeping it as the source.
    pub fn certify_effective_date_aging_from_source(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        source: &crate::ReportCertificate,
        effective_through: DateDay,
        buckets: &crate::AgingBuckets,
    ) -> Outcome<crate::CertifiedAging> {
        with_store!(&self.store, core => core.certify_effective_date_aging_from_source(
            &self.purposes(), principal, capability, source, effective_through, buckets
        ))
    }

    /// Replay a certified effective-date aging report under current read authority.
    pub fn replay_effective_date_aging(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::AgingCertificate,
    ) -> Outcome<crate::EffectiveDateAging> {
        with_store!(&self.store, core => core.replay_effective_date_aging(
            &self.purposes(), principal, capability, certificate
        ))
    }

    /// Compare the historical open-item fold with the stock trial balance under current read authority.
    pub fn reconcile_effective_date_aging(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::AgingReconciliationRequest,
    ) -> Outcome<crate::AgingReconciliation> {
        with_store!(&self.store, core => core.reconcile_effective_date_aging(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Certify the exact aging/control comparison and retain both native source closures.
    pub fn certify_effective_date_aging_reconciliation(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::AgingReconciliationRequest,
    ) -> Outcome<crate::CertifiedAgingReconciliation> {
        with_store!(&self.store, core => core.certify_effective_date_aging_reconciliation(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Certify a reconciliation from retained aging and control certificates,
    /// reused byte-for-byte, against the recipient's fixed request.
    pub fn certify_effective_date_aging_reconciliation_from_sources(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        aging: &crate::AgingCertificate,
        control: &crate::ReportCertificate,
        expected: &crate::AgingReconciliationRequest,
    ) -> Outcome<crate::CertifiedAgingReconciliation> {
        with_store!(&self.store, core => core.certify_effective_date_aging_reconciliation_from_sources(
            &self.purposes(), principal, capability, aging, control, expected
        ))
    }

    /// Replay an aging/control certificate against independently fixed recipient expectations.
    pub fn replay_effective_date_aging_reconciliation(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::AgingReconciliationCertificate,
        expected: &crate::AgingReconciliationRequest,
    ) -> Outcome<crate::AgingReconciliation> {
        with_store!(&self.store, core => core.replay_effective_date_aging_reconciliation(
            &self.purposes(), principal, capability, certificate, expected
        ))
    }

    /// Reconcile contractual installments and explicit unscheduled amounts to
    /// the native stock balance at the identical recorded and civil cutoff.
    pub fn reconcile_due_date_aging(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::AgingReconciliationRequest,
    ) -> Outcome<crate::DueDateAgingReconciliation> {
        with_store!(&self.store, core => core.reconcile_due_date_aging(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Certify the complete due-date aging and stock comparison at one prefix.
    pub fn certify_due_date_aging_reconciliation(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::AgingReconciliationRequest,
    ) -> Outcome<crate::CertifiedDueDateAgingReconciliation> {
        with_store!(&self.store, core => core.certify_due_date_aging_reconciliation(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Reuse retained due-date aging and stock certificates byte-for-byte.
    pub fn certify_due_date_aging_reconciliation_from_sources(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        aging: &crate::DueDateAgingCertificate,
        control: &crate::ReportCertificate,
        expected: &crate::AgingReconciliationRequest,
    ) -> Outcome<crate::CertifiedDueDateAgingReconciliation> {
        with_store!(&self.store, core => core.certify_due_date_aging_reconciliation_from_sources(
            &self.purposes(), principal, capability, aging, control, expected
        ))
    }

    /// Replay due-date reconciliation under current authority and an
    /// independently fixed recipient request.
    pub fn replay_due_date_aging_reconciliation(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::DueDateAgingReconciliationCertificate,
        expected: &crate::AgingReconciliationRequest,
    ) -> Outcome<crate::DueDateAgingReconciliation> {
        with_store!(&self.store, core => core.replay_due_date_aging_reconciliation(
            &self.purposes(), principal, capability, certificate, expected
        ))
    }

    /// Recipient-bound due-date aging and exact control tie-out as bounded JSONL.
    pub fn due_date_aging_reconciliation_jsonl(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::DueDateAgingReconciliationCertificate,
        expected: &crate::AgingReconciliationRequest,
    ) -> Outcome<String> {
        with_store!(&self.store, core => core.due_date_aging_reconciliation_jsonl(
            &self.purposes(), principal, capability, certificate, expected
        ))
    }

    /// Reconcile every selected posting leaf (or all of them) at ONE coordinate
    /// under current whole-book read authority; unselected leaves stay explicit.
    pub fn reconcile_aging_portfolio(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::aging::portfolio::AgingPortfolioRequest,
    ) -> Outcome<crate::aging::portfolio::AgingPortfolio> {
        with_store!(&self.store, core => core.reconcile_aging_portfolio(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Certify the whole portfolio from one shared aging/control source pair.
    pub fn certify_aging_portfolio(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::aging::portfolio::AgingPortfolioRequest,
    ) -> Outcome<crate::aging::portfolio::CertifiedAgingPortfolio> {
        with_store!(&self.store, core => core.certify_aging_portfolio(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Certify a portfolio from retained whole-book aging and control
    /// certificates, reused byte-for-byte, against the recipient's fixed request.
    pub fn certify_aging_portfolio_from_sources(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        aging: &crate::AgingCertificate,
        control: &crate::ReportCertificate,
        expected: &crate::aging::portfolio::AgingPortfolioRequest,
    ) -> Outcome<crate::aging::portfolio::CertifiedAgingPortfolio> {
        with_store!(&self.store, core => core.certify_aging_portfolio_from_sources(
            &self.purposes(), principal, capability, aging, control, expected
        ))
    }

    /// Replay any AsSupplied-supported report artifact under current authority.
    /// Families whose correctness depends on recipient-selected parameters
    /// (cash flow and aging reconciliation) intentionally refuse this shortcut.
    pub fn replay_report_artifact(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        bytes: &[u8],
        expected_digest: Option<&[u8; 32]>,
    ) -> Outcome<crate::ReplayedReportArtifact> {
        with_store!(&self.store, core => core.replay_report_artifact(
            &self.purposes(), principal, capability, bytes, expected_digest
        ))
    }

    /// Replay a report artifact with the recipient's independently retained
    /// scope/classification expectations. The artifact never supplies authority.
    pub fn replay_report_artifact_for(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        bytes: &[u8],
        expected_digest: Option<&[u8; 32]>,
        expected: crate::ReportArtifactExpectation<'_>,
    ) -> Outcome<crate::ReplayedReportArtifact> {
        with_store!(&self.store, core => core.replay_report_artifact_for(
            &self.purposes(), principal, capability, bytes, expected_digest, expected
        ))
    }

    /// Load native history only after the artifact's current scope is admitted,
    /// then replay its original coordinate and independently expected scope.
    pub fn replay_report_artifact_for_with_history(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        bytes: &[u8],
        expected_digest: Option<&[u8; 32]>,
        expected: crate::ReportArtifactExpectation<'_>,
    ) -> Outcome<crate::ReplayedReportArtifact> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.replay_report_artifact_for_with_history(
            &purposes, principal, capability, bytes, expected_digest, expected
        )))
    }

    /// Fold a summary trial balance by chart roots under current whole-book read authority.
    pub fn summary_trial_balance(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::SummaryRequest,
    ) -> Outcome<crate::SummaryTrialBalance> {
        with_store!(&self.store, core => core.summary_trial_balance(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Certify a summary trial balance under current read+produce authority.
    pub fn certify_summary_trial_balance(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::SummaryRequest,
    ) -> Outcome<crate::CertifiedSummaryTrialBalance> {
        with_store!(&self.store, core => core.certify_summary_trial_balance(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Replay historical summary membership and amounts under current read authority.
    pub fn replay_summary_trial_balance(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::SummaryCertificate,
    ) -> Outcome<crate::SummaryTrialBalance> {
        with_store!(&self.store, core => core.replay_summary_trial_balance(
            &self.purposes(), principal, capability, certificate
        ))
    }

    /// Replay a summary certificate, then compare its selector at HEAD.
    pub fn summary_certificate_status(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::SummaryCertificate,
    ) -> Outcome<crate::SummaryCertificateStatus> {
        with_store!(&self.store, core => core.summary_certificate_status(
            &self.purposes(), principal, capability, certificate
        ))
    }

    /// Read the same stock/activity statement at two fixed recorded frontiers.
    pub fn statement_diff(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::StatementDiffRequest,
    ) -> Outcome<crate::StatementDiff> {
        with_store!(&self.store, core => core.statement_diff(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Produce both native source certificates and the exact statement comparison bridge.
    pub fn certify_statement_diff(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::StatementDiffRequest,
    ) -> Outcome<crate::CertifiedStatementDiff> {
        with_store!(&self.store, core => core.certify_statement_diff(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Compare two recorded frontiers in the book's functional currency under
    /// current whole-book Read authority, hydrating complete retained history.
    pub fn functional_statement_diff(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::StatementDiffRequest,
    ) -> Outcome<crate::StatementDiff> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.functional_statement_diff(
            &purposes, principal, capability, request,
        )))
    }

    /// Certify the functional comparison and both original statement closures
    /// under current whole-book Read and Produce authority.
    pub fn certify_functional_statement_diff(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::StatementDiffRequest,
    ) -> Outcome<crate::CertifiedStatementDiff> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.certify_functional_statement_diff(
            &purposes, principal, capability, request,
        )))
    }

    /// Replay a certified statement comparison under current read authority.
    pub fn replay_statement_diff(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::StatementDiffCertificate,
    ) -> Outcome<crate::StatementDiff> {
        with_store!(&self.store, core => core.replay_statement_diff(
            &self.purposes(), principal, capability, certificate
        ))
    }

    /// Bridge two retained statement certificates under current read
    /// authority, replaying both in full; nothing is certified or written.
    pub fn diff_statement_certificates(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        before: &crate::ReportCertificate,
        after: &crate::ReportCertificate,
    ) -> Outcome<crate::StatementDiff> {
        with_store!(&self.store, core => core.diff_statement_certificates(
            &self.purposes(), principal, capability, before, after
        ))
    }

    /// Certify the bridge between two retained statement certificates, keeping
    /// both original sources rather than re-certifying their frontiers.
    pub fn compare_statement_certificates(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        before: &crate::ReportCertificate,
        after: &crate::ReportCertificate,
    ) -> Outcome<crate::CertifiedStatementDiff> {
        with_store!(&self.store, core => core.compare_statement_certificates(
            &self.purposes(), principal, capability, before, after
        ))
    }

    /// Trace one approved custom layout through every publication in the
    /// selected interval, preserving exact amounts beneath presentation.
    pub fn custom_statement_trace(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::CustomStatementTraceRequest,
    ) -> Outcome<crate::StatementTrace> {
        with_store!(&self.store, core => core.custom_statement_trace(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Retain the complete historical custom source chain and its attribution.
    pub fn certify_custom_statement_trace(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::CustomStatementTraceRequest,
    ) -> Outcome<crate::CertifiedStatementTrace> {
        with_store!(&self.store, core => core.certify_custom_statement_trace(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Trace a pinned custom layout using retained functional valuations.
    pub fn functional_custom_statement_trace(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::CustomStatementTraceRequest,
    ) -> Outcome<crate::StatementTrace> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.functional_custom_statement_trace(
            &purposes, principal, capability, request,
        )))
    }

    /// Retain every original functional custom source, including its valuation
    /// evidence, activation and presentation, before returning any trace.
    pub fn certify_functional_custom_statement_trace(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::CustomStatementTraceRequest,
    ) -> Outcome<crate::CertifiedStatementTrace> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.certify_functional_custom_statement_trace(
            &purposes, principal, capability, request,
        )))
    }

    /// Reconcile a complete adjacent-publication trace to its net statement comparison.
    pub fn statement_trace(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::StatementTraceRequest,
    ) -> Outcome<crate::StatementTrace> {
        with_store!(&self.store, core => core.statement_trace(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Retain a source certificate for every adjacent frontier in a statement trace.
    pub fn certify_statement_trace(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::StatementTraceRequest,
    ) -> Outcome<crate::CertifiedStatementTrace> {
        with_store!(&self.store, core => core.certify_statement_trace(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Trace every publication in the book's functional currency using the
    /// retained historical valuations under current whole-book authority.
    pub fn functional_statement_trace(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::StatementTraceRequest,
    ) -> Outcome<crate::StatementTrace> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.functional_statement_trace(
            &purposes, principal, capability, request,
        )))
    }

    /// Retain every functional statement source in the selected interval,
    /// preparing complete valuation history before certifying any source.
    pub fn certify_functional_statement_trace(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::StatementTraceRequest,
    ) -> Outcome<crate::CertifiedStatementTrace> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.certify_functional_statement_trace(
            &purposes, principal, capability, request,
        )))
    }

    /// Replay a certified statement trace under current read authority.
    pub fn replay_statement_trace(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::StatementTraceCertificate,
    ) -> Outcome<crate::StatementTrace> {
        with_store!(&self.store, core => core.replay_statement_trace(
            &self.purposes(), principal, capability, certificate
        ))
    }

    /// Attribute a saved statement comparison to every intermediate
    /// publication, keeping its original endpoint certificates.
    pub fn certify_statement_trace_from_diff(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        comparison: &crate::StatementDiffCertificate,
        max_publications: usize,
    ) -> Outcome<crate::CertifiedStatementTrace> {
        with_store!(&self.store, core => core.certify_statement_trace_from_diff(
            &self.purposes(), principal, capability, comparison, max_publications
        ))
    }

    /// Add complete publication attribution to a saved functional comparison
    /// while preserving its original endpoint certificates byte-for-byte.
    pub fn certify_functional_statement_trace_from_diff(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        comparison: &crate::StatementDiffCertificate,
        max_publications: usize,
    ) -> Outcome<crate::CertifiedStatementTrace> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.certify_functional_statement_trace_from_diff(
            &purposes, principal, capability, comparison, max_publications,
        )))
    }

    /// Read and classify native cash movements under current read authority.
    pub fn cash_flow(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::RollForwardRequest,
        definition: &crate::CashFlowDefinition,
    ) -> Outcome<crate::CashFlow> {
        with_store!(&self.store, core => core.cash_flow(
            &self.purposes(), principal, capability, request, definition
        ))
    }

    /// Certify classified cash movements under current read+produce authority.
    pub fn certify_cash_flow(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::RollForwardRequest,
        definition: &crate::CashFlowDefinition,
    ) -> Outcome<crate::CertifiedCashFlow> {
        with_store!(&self.store, core => core.certify_cash_flow(
            &self.purposes(), principal, capability, request, definition
        ))
    }

    /// Derive each cash leg's activity from an explicit reusable policy (account
    /// rules for non-cash counterparts, whole-leg overrides) at one native prefix.
    pub fn cash_flow_with_policy(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::RollForwardRequest,
        policy: &crate::cash_flow_policy::CashFlowPolicy,
    ) -> Outcome<crate::cash_flow_policy::PolicyCashFlow> {
        with_store!(&self.store, core => core.cash_flow_with_policy(
            &self.purposes(), principal, capability, request, policy
        ))
    }

    /// Certify a policy-derived cash flow through the original cash engine.
    pub fn certify_cash_flow_with_policy(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::RollForwardRequest,
        policy: &crate::cash_flow_policy::CashFlowPolicy,
    ) -> Outcome<crate::cash_flow_policy::CertifiedPolicyCashFlow> {
        with_store!(&self.store, core => core.certify_cash_flow_with_policy(
            &self.purposes(), principal, capability, request, policy
        ))
    }

    /// Partition original cash legs at one native coordinate using this book's
    /// existing runtime and query context. Each positive portion keeps its
    /// source leg's unit and direction; the portions must total that leg exactly.
    pub fn read_split_cash_flow(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::RollForwardRequest,
        definition: &crate::cash_flow_split::CashFlowSplitDefinition,
    ) -> Outcome<crate::cash_flow_split::SplitCashFlow> {
        with_store!(&self.store, core => core.split_cash_flow(
            &self.purposes(), principal, capability, request, definition
        ))
    }

    /// Certify exact original-leg portions under current read+produce authority,
    /// sharing the native producer and certificate with the async API.
    pub fn certify_cash_flow_split(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::RollForwardRequest,
        definition: &crate::cash_flow_split::CashFlowSplitDefinition,
    ) -> Outcome<crate::cash_flow_split::CertifiedSplitCashFlow> {
        with_store!(&self.store, core => core.certify_split_cash_flow(
            &self.purposes(), principal, capability, request, definition
        ))
    }

    /// Read an indirect earnings-to-cash workpaper at one native prefix under current read authority.
    pub fn indirect_cash_flow(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::IndirectCashFlowRequest,
    ) -> Outcome<crate::IndirectCashFlow> {
        with_store!(&self.store, core => core.indirect_cash_flow(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Certify an indirect earnings-to-cash workpaper under current read+produce authority.
    pub fn certify_indirect_cash_flow(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::IndirectCashFlowRequest,
    ) -> Outcome<crate::CertifiedIndirectCashFlow> {
        with_store!(&self.store, core => core.certify_indirect_cash_flow(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Refold daily spending cells and immutable admission receipts from native
    /// history. Requires current whole-book read and verify authority; drift is
    /// a finding and never resets the budget.
    pub fn verify_usage(
        &mut self,
        capability: &fa_policy::Capability,
        known_at: Option<CommitSeq>,
    ) -> Outcome<fa_journal::UsageVerification> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.verify_usage(&purposes, capability, known_at)
        ))
    }

    /// Compare immutable leg mirrors and topology with canonical entry payloads.
    /// `None` selects the current head; an explicit sequence checks that prefix.
    /// Drift is reported without changing the book.
    pub fn verify_projections(
        &self,
        known_at: Option<CommitSeq>,
    ) -> Result<fa_journal::ProjectionVerification, BookError> {
        with_store!(&self.store, core => core.verify_projections(&self.purposes(), known_at))
    }

    /// Preview an explicit leg-projection recovery without writing (fa-avx):
    /// admission first, then the complete native history, then every source
    /// Entry checked against its creation before any change is derived. The
    /// preview is bound to this exact head and partition root.
    pub fn prepare_projection_rebuild(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::PreparedProjectionRebuild> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.prepare_projection_rebuild_with_history(&purposes, principal, capability)
        ))
    }

    /// Publish exactly the repair [`Book::prepare_projection_rebuild`]
    /// previewed, in one commit, then recheck projections and open items
    /// independently. Authority is rechecked, and the repair is refused as
    /// stale when the head or the partition root moved since it was prepared.
    pub fn publish_projection_rebuild(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        prepared: crate::PreparedProjectionRebuild,
    ) -> Outcome<crate::ProjectionRebuild> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.publish_projection_rebuild(&purposes, principal, capability, prepared)
        ))
    }

    /// Rebuild every leg mirror and projection edge from the journal in one
    /// commit, then recheck projections and open items independently. A clean
    /// book is a true no-op. Read, verify and schema_change are required, and
    /// no caller value enters the repair.
    pub fn rebuild_projections(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::ProjectionRebuild> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.rebuild_projections(&purposes, principal, capability)
        ))
    }

    /// Verify native history and preview an explicit common-idempotency
    /// recovery without publishing. Requires current whole-book Read and
    /// SchemaChange authority before loading any retained history. Call
    /// `prepared.abort()` to release a preview without publishing it.
    pub fn prepare_outcome_rebuild(
        &mut self,
        capability: fa_policy::Capability,
    ) -> Outcome<crate::PreparedOutcomeRebuild> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.prepare_outcome_rebuild(&purposes, capability)
        ))
    }

    /// Publish the exact prepared idempotency recovery in one commit. The
    /// original capability, current policy and source head are rechecked;
    /// an already-covered book consumes no sequence.
    pub fn publish_outcome_rebuild(
        &mut self,
        prepared: crate::PreparedOutcomeRebuild,
    ) -> Outcome<crate::OutcomeRebuild> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.publish_outcome_rebuild(&purposes, prepared)
        ))
    }

    /// Explicitly establish common idempotency coverage from verified native
    /// history. Legacy collisions or rewritten source entries refuse without
    /// publishing any part of the recovery.
    pub fn rebuild_outcomes(
        &mut self,
        capability: fa_policy::Capability,
    ) -> Outcome<crate::OutcomeRebuild> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.rebuild_outcomes(&purposes, capability)
        ))
    }

    /// Compare every posted leg's `applied` mirror with the open-item fold.
    pub fn verify_open_items(&self) -> Result<OpenItemVerification, BookError> {
        with_store!(&self.store, core => core.verify_open_items(&self.purposes()))
    }

    /// Refold every limited account's `LimitCell` from the journal and
    /// compare it with the stored cell (`fa verify availability`, plan
    /// §5.4–5.5). Drift is a finding, never a repair.
    pub fn verify_availability(&self) -> Result<AvailabilityVerification, BookError> {
        with_store!(&self.store, core => core.verify_availability(&self.purposes()))
    }

    /// Compare every `Schedule` vertex and `SCHEDULED_BY` mirror with the
    /// journal fold (`fa verify schedules`, plan §7.6). Drift is a finding,
    /// never a repair.
    pub fn verify_schedules(
        &self,
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_journal::ScheduleVerification> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.verify_schedules(&scope.purposes))?,
        ))
    }

    /// [`Self::verify_schedules`] after loading retained native history under
    /// current whole-book Read and Verify authority, as a reopened or
    /// checkpointed book needs for its asset schedules. Publishes nothing.
    pub fn verify_schedules_with_history(
        &mut self,
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_journal::ScheduleVerification> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.verify_schedules_with_history(&purposes, capability)
        ))
    }

    /// Recompute every FX-valued entry recorded at or before `known_at` (the
    /// head when `None`) from the Rate documents it cites, under the law it
    /// names (plan §6.4, §15.3 `fa verify fx-conversion`; FA-INV-01 `base`).
    pub fn verify_fx_conversions(
        &self,
        capability: &fa_policy::Capability,
        known_at: Option<CommitSeq>,
    ) -> Outcome<fa_journal::FxConversionVerification> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let seq = match scope.admit_whole_book(known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.verify_fx_conversions(&scope.purposes, Some(seq)))?,
        ))
    }

    /// Verify FX laws against complete native history after reopening a book.
    /// Current whole-book Read and Verify authority admit loading and replay;
    /// the selected prefix is retained and no journal commit is published.
    pub fn verify_fx_conversions_with_history(
        &mut self,
        capability: &fa_policy::Capability,
        known_at: Option<CommitSeq>,
    ) -> Outcome<fa_journal::FxConversionVerification> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.verify_fx_conversions_with_history(&purposes, capability, known_at)
        ))
    }

    /// Compare period projections with retained birth declarations and
    /// transitions (plan §7.3, FA-INV-02). Complete journal integrity additionally
    /// requires [`Self::verify_periods_with_history`]; this projection check alone
    /// cannot discover a year whose control and all period vertices were retired.
    pub fn verify_periods(
        &self,
        capability: &fa_policy::Capability,
        known_at: Option<CommitSeq>,
    ) -> Outcome<fa_journal::PeriodVerification> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let seq = match scope.admit_whole_book(known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(self.verify_periods_internal(&scope.purposes, Some(seq))?))
    }

    pub(crate) fn verify_periods_internal(
        &self,
        purposes: &PurposeContexts,
        known_at: Option<CommitSeq>,
    ) -> Result<fa_journal::PeriodVerification, BookError> {
        with_store!(&self.store, core => core.verify_periods(purposes, known_at))
    }

    /// Verify complete native Entry history and period projections at one
    /// captured prefix under current whole-book Read and Verify authority.
    /// Loads retained history after checkpoint reopen without publishing.
    pub fn verify_periods_with_history(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        known_at: Option<CommitSeq>,
    ) -> Outcome<fa_journal::PeriodHistoryVerification> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.verify_periods_with_history(&purposes, principal, capability, known_at)
        ))
    }

    /// Explain an account's register cells in one period (`fa explain
    /// balance`): the cells, the fold they belong to, every contributing leg
    /// with its recorded sequence, and the cells' known-at history. `None`
    /// selects the current head; the result records the resolved sequence.
    pub fn explain_balance(
        &self,
        account: VId,
        period_code: &str,
        known_at: Option<CommitSeq>,
    ) -> Result<BalanceExplanation, BookError> {
        with_store!(&self.store, core => core.explain_balance(&self.purposes(), account, period_code, known_at))
    }

    /// Rank the entries visible at `known_at` (the head when `None`) whose
    /// description or memos match `query`, with the caller's `documents`
    /// records in the same index (`fa search`; see [`crate::search`]): an
    /// index rebuilt from the journal for this query and never stored.
    pub fn search(
        &self,
        query: &str,
        known_at: Option<CommitSeq>,
        documents: &[crate::SearchIndexableRecord],
        kind: Option<crate::SearchRecordKind>,
    ) -> Result<crate::SearchResults, BookError> {
        with_store!(&self.store, core => core.search(&self.purposes(), query, known_at, documents, kind))
    }

    /// Rebuild the search index at `known_at` (the head when `None`) over
    /// every visible entry and the caller's `documents_and_findings`, and
    /// verify its corpus hash and manifest digest (`fa verify search`; see
    /// [`crate::search`]).
    pub fn verify_search(
        &self,
        known_at: Option<CommitSeq>,
        documents_and_findings: &[crate::SearchIndexableRecord],
    ) -> Result<crate::SearchVerification, BookError> {
        with_store!(&self.store, core => core.verify_search(&self.purposes(), known_at, documents_and_findings))
    }

    /// `selection` at `from` and at `to` (the head when `None`), what
    /// changed between them, and every entry recorded after `from` through
    /// `to` (`fa diff`; see [`crate::ledger_diff`]).
    pub fn ledger_diff(
        &self,
        capability: &fa_policy::Capability,
        selection: &crate::TrialBalanceSelection,
        from: CommitSeq,
        to: Option<CommitSeq>,
    ) -> Outcome<crate::LedgerDiff> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.ledger_diff(&scope.purposes, selection, from, to))?,
        ))
    }

    /// Run a compiled profile query at `known_at` (`fa query`; see
    /// [`crate::query`]): native execution over one recorded prefix. A bounded
    /// open-amount pipeline combines its source read and historical fold with
    /// a native continuation; `certify_query` binds both stages in v2.
    /// With `period`, the period must exist there.
    pub fn query_native(
        &self,
        native: &crate::NativeQuery,
        known_at: CommitSeq,
        period: Option<&str>,
    ) -> Outcome<crate::QueryRows> {
        with_store!(&self.store, core => core.query_native(&self.purposes(), native, known_at, period))
    }

    /// Run a native profile query at an explicitly selected sequence under
    /// current authority. Known-at ceilings are enforced before any graph
    /// read; other scoped graph caveats remain unsupported and refuse.
    pub fn query_native_for(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        native: &crate::NativeQuery,
        known_at: CommitSeq,
        period: Option<&str>,
    ) -> Outcome<crate::QueryRows> {
        with_store!(&self.store, core => core.query_native_for(
            &self.purposes(), principal, capability, native, known_at, period
        ))
    }

    /// Run a profile statement and certify exactly its result (`fa query
    /// --certify`); see [`crate::QueryCertificate`].
    pub fn certify_query(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        statement: &str,
    ) -> Outcome<crate::CertifiedQuery> {
        with_store!(&self.store, core => core.certify_query(
            &self.purposes(), principal, capability, statement
        ))
    }

    /// Replay a query certificate under current read authority.
    pub fn replay_query(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::QueryCertificate,
    ) -> Outcome<crate::QueryRows> {
        with_store!(&self.store, core => core.replay_query(
            &self.purposes(), principal, capability, certificate
        ))
    }

    /// Replay a query certificate, then run its statement at the head.
    pub fn query_certificate_status(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::QueryCertificate,
    ) -> Outcome<crate::QueryCertificateStatus> {
        with_store!(&self.store, core => core.query_certificate_status(
            &self.purposes(), principal, capability, certificate
        ))
    }

    /// Run a registered Lantern procedure over the trunk as known at
    /// `known_at` (the head when `None`) and, for the historical folds,
    /// through `effective_through`: a pure read (plan §11), refused at the
    /// first charge past `budget` (fa-1tvm).
    pub fn run_procedure(
        &self,
        procedure: &dyn fa_lantern::Procedure,
        known_at: Option<CommitSeq>,
        effective_through: Option<fa_time::DateDay>,
        budget: Option<u64>,
    ) -> Result<fa_lantern::ProcedureRun, BookError> {
        with_store!(&self.store, core => core.run_procedure(&self.purposes(), procedure, known_at, effective_through, budget))
    }

    /// Incrementally advance a derived bitemporal Z-set projection index via
    /// `delta_since` (`fa-r8zg.8`, `FA-INV-04`, Doctrine #8 capability-checked).
    pub fn advance_projection_index(
        &self,
        capability: &fa_policy::Capability,
        index: &mut fa_registers::BitemporalProjectionIndex,
        target: Option<CommitSeq>,
    ) -> Outcome<fa_registers::ProjectionWork> {
        with_store!(&self.store, core => core.advance_projection_index(
            &self.purposes(),
            capability,
            index,
            target,
        ))
    }

    /// Rebuild a derived bitemporal Z-set projection index deterministically
    /// from the immutable journal through `known_at` (`FA-INV-04`, `fa-r8zg.8`).
    pub fn rebuild_projection_index(
        &self,
        capability: &fa_policy::Capability,
        known_at: Option<CommitSeq>,
    ) -> Outcome<fa_registers::BitemporalProjectionIndex> {
        with_store!(&self.store, core => core.rebuild_projection_index(
            &self.purposes(),
            capability,
            known_at,
        ))
    }

    /// Query active valid-time relationship edges (`CONTROLS`, `OWNS`,
    /// `RELATED_TO`) from a derived Z-set projection index in `O(log N + |tail|)`.
    pub fn query_projection_controls(
        index: &fa_registers::BitemporalProjectionIndex,
        branch_id: fa_model::Id128,
        known_at: CommitSeq,
        effective_day: DateDay,
    ) -> Result<
        (
            Vec<fa_registers::IndexedRelationship>,
            fa_registers::ProjectionWork,
        ),
        BookError,
    > {
        Ok(fa_lantern::projection::query_active_controls(
            index,
            branch_id,
            known_at,
            effective_day,
        )?)
    }

    /// Prove bit-for-bit equivalence between the derived Z-set projection index,
    /// a fresh journal rebuild, and an unindexed `Snapshot::read` refold.
    pub fn verify_projection_index(
        &self,
        capability: &fa_policy::Capability,
        index: &fa_registers::BitemporalProjectionIndex,
        known_at: Option<CommitSeq>,
        effective_from: Option<DateDay>,
        effective_through: Option<DateDay>,
    ) -> Outcome<fa_registers::ProjectionSlice> {
        with_store!(&self.store, core => core.verify_projection_index(
            &self.purposes(),
            capability,
            index,
            known_at,
            effective_from,
            effective_through,
        ))
    }

    /// Build a deterministic flow-of-funds exhibit over the money-flow projection
    /// anchored at `account` and `source` (`fa-cet`, `fa-949`).
    pub fn flow_of_funds_exhibit(
        &self,
        account: VId,
        source: VId,
        known_at: Option<CommitSeq>,
        effective_through: Option<fa_time::DateDay>,
    ) -> Result<fa_statements::render::FlowOfFundsExhibit, BookError> {
        with_store!(&self.store, core => core.flow_of_funds_exhibit(&self.purposes(), account, source, known_at, effective_through))
    }

    /// Admit explicit current procedure scope before loading its native history.
    pub fn prepare_procedure_history(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        procedure: &str,
        produce: bool,
    ) -> Outcome<()> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.prepare_procedure_history(
            &purposes, principal, capability, procedure, produce
        )))
    }

    /// Discover a retained procedure's identity under Read and admit its
    /// additional scope before hydrating the native inputs needed for replay.
    pub fn prepare_retained_procedure_history(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &[u8; 32],
    ) -> Outcome<()> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.prepare_retained_procedure_history(
            &purposes, principal, capability, certificate
        )))
    }

    /// Execute with current Read and procedure-specific authority, hydrating
    /// retained native history as needed. Does not require Produce or publish.
    pub fn run_procedure_with_history(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::ProcedureRequest,
    ) -> Outcome<fa_lantern::ProcedureRun> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.run_procedure_with_history(
            &purposes, principal, capability, request
        )))
    }

    /// Certify a registered procedure under current read and produce authority.
    /// The complete source closure is retained only when explicitly published.
    pub fn certify_procedure(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::ProcedureRequest,
    ) -> Outcome<crate::CertifiedProcedure> {
        with_store!(&self.store, core => core.certify_procedure(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Certify a procedure from a cold book after Read, Produce and any bank
    /// Reconcile scope are all admitted. Retains no artifact until requested.
    pub fn certify_procedure_with_history(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::ProcedureRequest,
    ) -> Outcome<crate::CertifiedProcedure> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.certify_procedure_with_history(
            &purposes, principal, capability, request
        )))
    }

    /// Replay an original procedure after admitted native history hydration.
    pub fn replay_procedure_with_history(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::ProcedureCertificate,
    ) -> Outcome<fa_lantern::ProcedureRun> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.replay_procedure_with_history(
            &purposes, principal, capability, certificate
        )))
    }

    /// Replay an analytic certificate, then compare its exact procedure and
    /// original question at the current head, under current read authority.
    pub fn procedure_certificate_status(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::ProcedureCertificate,
    ) -> Outcome<crate::ProcedureCertificateStatus> {
        with_store!(&self.store, core => core.procedure_certificate_status(
            &self.purposes(), principal, capability, certificate
        ))
    }

    /// Admit current authority before loading native history and comparing a
    /// saved analytic result with the same procedure's present result.
    pub fn procedure_certificate_status_with_history(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::ProcedureCertificate,
    ) -> Outcome<crate::ProcedureCertificateStatus> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.procedure_certificate_status_with_history(
            &purposes, principal, capability, certificate
        )))
    }

    /// Publish every occurrence in a retained procedure run atomically.
    /// Retrying its certificate returns the original publication and identities.
    pub fn record_findings(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &[u8; 32],
    ) -> Outcome<crate::findings::RecordedFindings> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.record_findings(
            &purposes, principal, capability, certificate
        )))
    }

    /// Replay the complete original observations in one recorded run.
    pub fn read_findings(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &[u8; 32],
    ) -> Outcome<crate::findings::RecordedFindings> {
        let purposes = self.purposes();
        with_store!(&self.store, core => self.runtime.block_on(core.read_findings(
            &purposes, principal, capability, certificate
        )))
    }

    /// Read and replay a recorded run from a cold book with admitted history.
    pub fn read_findings_with_history(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &[u8; 32],
    ) -> Outcome<crate::findings::RecordedFindings> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.read_findings_with_history(
            &purposes, principal, capability, certificate
        )))
    }

    /// Resolve an immutable finding with the retained run's admitted history.
    pub fn finding_by_vid_with_history(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        finding: VId,
    ) -> Outcome<crate::findings::RecordedFinding> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.finding_by_vid_with_history(
            &purposes, principal, capability, finding
        )))
    }

    /// Discover recorded procedure runs at one fixed publication frontier.
    /// Native manifests are checked through HEAD and each returned run is
    /// replayed before any page is returned. This does not publish a journal entry.
    pub fn finding_runs(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::findings::lookup::FindingRunPageRequest,
    ) -> Outcome<crate::findings::lookup::FindingRunPage> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.finding_runs(
            &purposes, principal, capability, request
        )))
    }

    /// Resolve one immutable finding after replaying its certified source run.
    pub fn finding_by_vid(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        finding: VId,
    ) -> Outcome<crate::findings::RecordedFinding> {
        let purposes = self.purposes();
        with_store!(&self.store, core => self.runtime.block_on(core.finding_by_vid(
            &purposes, principal, capability, finding
        )))
    }

    /// Verify a finding's complete decision chain before selecting a cutoff.
    /// History hydration may update the substrate's disposable read state.
    pub fn finding_review_history(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        finding: VId,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::findings::review::FindingReviewHistory> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.finding_review_history(
            &purposes, principal, capability, finding, known_at
        )))
    }

    /// Read all observations and their verified human decisions at one cutoff.
    /// This is the inventory of one certified run, including unreviewed findings.
    pub fn finding_run_review_history(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &[u8; 32],
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::findings::review::FindingRunReviewHistory> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.finding_run_review_history(
            &purposes, principal, capability, certificate, known_at
        )))
    }

    /// Append an independently authorized human review without changing a finding.
    pub fn review_finding(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::findings::review::FindingReviewRequest,
    ) -> Outcome<crate::findings::review::FindingReview> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.review_finding(
            &purposes, principal, capability, request
        )))
    }

    /// Review an explicit selection from one retained finding run in ONE
    /// native transaction: any refused request refuses the whole set.
    pub fn review_finding_run(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &[u8; 32],
        requests: &[crate::findings::review::FindingReviewRequest],
    ) -> Outcome<Vec<crate::findings::review::FindingReview>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.review_finding_run(
            &purposes, principal, capability, certificate, requests
        )))
    }

    /// Produce the original numbered workpaper from a replayed recorded run.
    pub fn finding_workpaper(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &[u8; 32],
    ) -> Outcome<crate::findings::FindingWorkpaper> {
        let purposes = self.purposes();
        with_store!(&self.store, core => self.runtime.block_on(core.finding_workpaper(
            &purposes, principal, capability, certificate
        )))
    }

    /// Produce a verified source workpaper after admitted native hydration.
    pub fn finding_workpaper_with_history(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &[u8; 32],
    ) -> Outcome<crate::findings::FindingWorkpaper> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.finding_workpaper_with_history(
            &purposes, principal, capability, certificate
        )))
    }

    /// Recompute a saved finding workpaper from a cold book's native history.
    pub fn replay_finding_workpaper_with_history(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        bytes: &[u8],
    ) -> Outcome<crate::findings::RecordedFindings> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.replay_finding_workpaper_with_history(
            &purposes, principal, capability, bytes
        )))
    }

    /// Produce an unchanged source workpaper and its separate review appendix.
    pub fn finding_review_workpaper(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &[u8; 32],
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::findings::review::FindingReviewWorkpaper> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.finding_review_workpaper(
            &purposes, principal, capability, certificate, known_at
        )))
    }

    /// Verify a complete original workpaper against retained native history.
    pub fn replay_finding_workpaper(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        bytes: &[u8],
    ) -> Outcome<crate::findings::RecordedFindings> {
        let purposes = self.purposes();
        with_store!(&self.store, core => self.runtime.block_on(core.replay_finding_workpaper(
            &purposes, principal, capability, bytes
        )))
    }

    /// Verify both original observations and a fixed-cutoff human review appendix.
    pub fn replay_finding_review_workpaper(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        bytes: &[u8],
    ) -> Outcome<crate::findings::review::FindingRunReviewHistory> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.replay_finding_review_workpaper(
            &purposes, principal, capability, bytes
        )))
    }

    /// Verify that a delivered review workpaper answers an independent source
    /// and exact review cutoff, then replay every observation and decision.
    pub fn replay_finding_review_workpaper_for(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        bytes: &[u8],
        expected: &crate::findings::review::workpaper::FindingReviewExpectation,
    ) -> Outcome<crate::findings::review::FindingRunReviewHistory> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.replay_finding_review_workpaper_for(
            &purposes, principal, capability, bytes, expected
        )))
    }

    /// Stock balances from inception through the latest selected period's end.
    pub fn trial_balance(
        &self,
        capability: &fa_policy::Capability,
        periods: &[String],
    ) -> Outcome<TrialBalance> {
        self.trial_balance_at(capability, periods, None)
    }

    /// Stock balances through the latest selected period, at a recorded frontier.
    /// `None` selects the current head; the result records the resolved sequence.
    pub fn trial_balance_at(
        &self,
        capability: &fa_policy::Capability,
        periods: &[String],
        known_at: Option<CommitSeq>,
    ) -> Outcome<TrialBalance> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let selection = crate::ReportSelection::TrialBalance(
            crate::TrialBalanceSelection::Periods(periods.to_vec()),
        );
        let seq = match scope.admit_report(&selection, known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.trial_balance_at(&scope.purposes, periods, Some(seq)))?,
        ))
    }

    pub(crate) fn trial_balance_at_internal(
        &self,
        periods: &[String],
        known_at: Option<CommitSeq>,
    ) -> Result<TrialBalance, BookError> {
        with_store!(&self.store, core => core.trial_balance_at(&self.purposes(), periods, known_at))
    }

    /// Load the delta window back to the oldest maintained register cursor
    /// so head reads in this process can fold just the tail after each
    /// cursor (fa-715; see [`AsyncBook::prepare_head_reads`]).
    pub fn prepare_head_reads(
        &mut self,
        principal: VId,
        capability: &fa_journal::Capability,
    ) -> Outcome<()> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.prepare_head_reads(
            &purposes, principal, capability,
        )))
    }

    /// Load the head delta window for a civil cutoff that can be answered
    /// with complete periods. Uses the same authority as other head reads.
    pub fn prepare_as_of_head_read(
        &mut self,
        principal: VId,
        capability: &fa_journal::Capability,
        day: DateDay,
    ) -> Outcome<()> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.prepare_head_reads_through(
            &purposes, principal, capability, Some(day),
        )))
    }

    /// The trial balance at the head and how it was served: maintained
    /// cells plus the exact tail, or the literal fold and why (plan §17).
    pub fn trial_balance_served(
        &self,
        capability: &fa_policy::Capability,
        periods: &[String],
    ) -> Outcome<(TrialBalance, fa_registers::Served)> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        scope.trial_balance_served(periods)
    }

    /// The period activity at the head and how it was served (plan §17).
    pub fn period_activity_served(
        &self,
        capability: &fa_policy::Capability,
        periods: &[String],
    ) -> Outcome<(TrialBalance, fa_registers::Served)> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        scope.period_activity_served(periods)
    }

    /// Stock balances through an inclusive civil date, including opening history.
    /// Complete periods use checked maintained cells and their exact tails when
    /// available; other cutoffs retain the literal journal fold.
    pub fn balance_as_of(
        &self,
        capability: &fa_policy::Capability,
        day: DateDay,
        known_at: Option<CommitSeq>,
    ) -> Outcome<TrialBalance> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        scope.balance_as_of(day, known_at)
    }

    /// Literal movements in the selected periods, with each period counted once.
    /// This does not apply income-statement class exclusions.
    pub fn period_activity(
        &self,
        capability: &fa_policy::Capability,
        periods: &[String],
        known_at: Option<CommitSeq>,
    ) -> Outcome<TrialBalance> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let selection = crate::TrialBalanceSelection::Activity(periods.to_vec()).into();
        let seq = match scope.admit_report(&selection, known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.period_activity(&scope.purposes, periods, Some(seq)))?,
        ))
    }

    pub(crate) fn period_activity_internal(
        &self,
        periods: &[String],
        known_at: Option<CommitSeq>,
    ) -> Result<TrialBalance, BookError> {
        with_store!(&self.store, core => core.period_activity(&self.purposes(), periods, known_at))
    }

    /// Load a report's retained native history when its symbols or selected
    /// prefix require it. Current whole-book Read admission precedes loading;
    /// report evaluation verifies the selected context afterward. This never
    /// publishes a journal commit or repairs a changed registry mirror.
    pub fn prepare_report_history(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        known_at: Option<CommitSeq>,
    ) -> Outcome<()> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.prepare_report_history(&purposes, principal, capability, known_at)
        ))
    }

    /// The genesis spec journaled on the book root (base unit, calendar,
    /// opening date, entities).
    pub fn spec(&self) -> Result<BookSpec, BookError> {
        with_store!(&self.store, core => core.spec(&self.purposes()))
    }

    /// Materialize a storage checkpoint over the committed spine (plan §16.6).
    /// A fresh reopen starts with a lazy delta window at the compacted frontier.
    /// Authorized head reads can reload retained commit capsules. Certified
    /// reads remain intact.
    pub fn compact_storage(&mut self) -> Result<(), BookError> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.compact_storage(&purposes)))
    }

    /// Whether the current resident delta window includes commits since `since`.
    /// A fresh reopen can return `false` until retained capsules are loaded.
    pub fn has_delta_since(&self, since: CommitSeq) -> Result<bool, BookError> {
        with_store!(&self.store, core => core.has_delta_since(&self.purposes(), since))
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
        if replay.context().book_id != source_book || replay.spec()?.book_id != source_book {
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

    /// Install complete additive routes for period-end FX revaluation.
    pub fn set_fx_revaluation_routes(
        &mut self,
        request: crate::FxRevaluationRoutesRequest,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::FxRevaluationRoutesRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.set_fx_revaluation_routes(&purposes, request, capability)
        ))
    }

    /// Read journaled FX routes at an effective date and recorded prefix.
    pub fn fx_revaluation_routes_at(
        &mut self,
        effective_date: DateDay,
        known_at: Option<CommitSeq>,
        capability: &fa_policy::Capability,
    ) -> Outcome<Option<crate::FxRevaluationRoutes>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.fx_revaluation_routes_at(&purposes, effective_date, known_at, capability)
        ))
    }

    /// List the routed account/entity scopes requiring closing-rate selection.
    pub fn fx_close_inventory_at(
        &mut self,
        period: &str,
        known_at: CommitSeq,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::FxCloseInventory> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.fx_close_inventory_at(&purposes, period, known_at, capability)
        ))
    }

    /// Prepare one native revaluation per required scope at the same prefix.
    pub fn prepare_fx_close_at(
        &mut self,
        period: &str,
        known_at: CommitSeq,
        bindings: &[crate::FxCloseRateBinding],
        capability: &fa_policy::Capability,
    ) -> Outcome<Vec<crate::PreparedFxRevaluation>> {
        let purposes = self.purposes();
        let arithmetic = self.root.restrict::<asupersync::cx::cap::None>();
        let mut budget = fa_money::rate::ArithmeticBudget::new(
            &arithmetic,
            fa_money::rate::BudgetLimits::uniform(1_000_000, 0),
            4096,
        );
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.prepare_fx_close_at(&purposes, period, known_at, bindings, capability, &mut budget)
        ))
    }

    /// Derive a period-end adjustment from immutable exposure and carrying
    /// values. Retain its PostIntent for review; ordinary planning and posting
    /// independently reproduce the basis and guard publication.
    pub fn prepare_fx_revaluation(
        &mut self,
        request: &crate::FxRevaluationRequest,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::PreparedFxRevaluation> {
        self.prepare_fx_revaluation_at(request, None, capability)
    }

    /// Derive a native period-end revaluation at a chosen recorded prefix
    /// under current authority. With no selector, derive at HEAD.
    pub fn prepare_fx_revaluation_at(
        &mut self,
        request: &crate::FxRevaluationRequest,
        known_at: Option<CommitSeq>,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::PreparedFxRevaluation> {
        let purposes = self.purposes();
        let arithmetic = self.root.restrict::<asupersync::cx::cap::None>();
        let mut budget = fa_money::rate::ArithmeticBudget::new(
            &arithmetic,
            fa_money::rate::BudgetLimits::uniform(1_000_000, 0),
            4096,
        );
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.prepare_fx_revaluation_at(&purposes, request, known_at, capability, &mut budget)
        ))
    }

    /// Fold journal-derived balances and execute current-rate FX translation
    /// (`ASC 830-30 / IAS 21.39`, plan §12.4) with immediate byte-for-byte
    /// certificate replay and optional review-only CTA recycling proposal.
    pub fn translate_fx_period(
        &mut self,
        request: &crate::FxTranslationRequest,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::FxTranslationOutcome> {
        let purposes = self.purposes();
        let arithmetic = self.root.restrict::<asupersync::cx::cap::None>();
        let mut budget = fa_money::rate::ArithmeticBudget::new(
            &arithmetic,
            fa_money::rate::BudgetLimits::uniform(1_000_000, 0),
            4096,
        );
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.translate_fx_period(&purposes, request, capability, &mut budget)
        ))
    }

    /// Fold journal-derived balances and execute temporal-method FX
    /// remeasurement (`ASC 830-10-45-17 / IAS 21.23`, plan §12.4) with
    /// immediate byte-for-byte certificate replay and optional review-only
    /// remeasurement entry proposal.
    pub fn remeasure_fx_period(
        &mut self,
        request: &crate::FxRemeasurementRequest,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::FxRemeasurementOutcome> {
        let purposes = self.purposes();
        let arithmetic = self.root.restrict::<asupersync::cx::cap::None>();
        let mut budget = fa_money::rate::ArithmeticBudget::new(
            &arithmetic,
            fa_money::rate::BudgetLimits::uniform(1_000_000, 0),
            4096,
        );
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.remeasure_fx_period(&purposes, request, capability, &mut budget)
        ))
    }

    /// Install the complete effective-dated nominal-to-equity routing map.
    pub fn set_closing_routes(
        &mut self,
        request: fa_journal::chart::ClosingRoutesRequest,
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_journal::chart::ClosingRoutesRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.set_closing_routes(&purposes, request, capability)
        ))
    }

    /// Read routing history under current whole-book read authority.
    pub fn closing_routes_at(
        &self,
        effective_date: DateDay,
        known_at: Option<CommitSeq>,
        capability: &fa_policy::Capability,
    ) -> Outcome<Option<fa_journal::chart::ClosingRoutes>> {
        let purposes = self.purposes();
        with_store!(&self.store, core =>
            core.closing_routes_at(&purposes, effective_date, known_at, capability)
        )
    }

    /// Prepare an exact first close or delta-only reclose without publishing.
    /// Seal its proposal once, retain a PostIntent for independent approval,
    /// and use plan/commit_plan for ordinary native admission and publication.
    pub fn prepare_year_end_close(
        &mut self,
        request: &fa_journal::closing::YearEndCloseRequest,
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_journal::closing::PreparedYearEndClose> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.prepare_year_end_close(&purposes, request, capability))
        )
    }

    /// Prepare an exact close review for a dedicated draft under Read and
    /// Post. Native publication still needs an independent promoter holding
    /// Approve and Close; the planner gains no trunk authority.
    pub fn prepare_year_end_close_for_draft(
        &mut self,
        request: &fa_journal::closing::YearEndCloseRequest,
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_journal::closing::PreparedYearEndClose> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.prepare_year_end_close_for_draft(&purposes, request, capability))
        )
    }

    /// Prepare the exact residual of a Locked year for one dedicated case.
    /// Retain it in a scenario, rehearse and dual-approve that case, then use
    /// post_case; a standalone plan cannot publish this Locked-period close.
    pub fn prepare_year_end_close_for_case(
        &mut self,
        request: &fa_journal::closing::YearEndCloseRequest,
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_journal::closing::PreparedYearEndClose> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.prepare_year_end_close_for_case(&purposes, request, capability))
        )
    }

    /// Check zero nominal balances at the last close and expose later deltas.
    pub fn verify_year_end_close(
        &mut self,
        fiscal_year: i32,
        known_at: Option<CommitSeq>,
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_journal::closing::YearEndCloseVerification> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.verify_year_end_close(&purposes, fiscal_year, known_at, capability))
        )
    }

    /// Authenticate a closed fiscal-year basis, including both nominal
    /// currencies and retained functional amounts. This read records no task.
    pub fn verify_year_end_close_checkpoint(
        &mut self,
        fiscal_year: i32,
        known_at: Option<CommitSeq>,
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_journal::closing::YearEndCloseCheckpoint> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.verify_year_end_close_checkpoint(&purposes, fiscal_year, known_at, capability)))
    }

    /// Derive a period-balance allocation instruction from the current immutable journal.
    pub fn prepare_balance_allocation(
        &mut self,
        request: &crate::BalanceAllocationRequest,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::PreparedBalanceAllocation> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.prepare_balance_allocation(&purposes, request, capability)))
    }

    /// Revalidate a source-bound balance allocation review and rehearse through the real kernel.
    pub fn plan_balance_allocation(
        &mut self,
        review: &crate::BalanceAllocationReview,
        expected_digest: [u8; 32],
        approvals: Vec<fa_model::ApprovalRef>,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::PostPlan> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.plan_balance_allocation(
            &purposes,
            review,
            expected_digest,
            approvals,
            capability,
        )))
    }

    /// Revalidate the selected balance and rehearse an intake for its exact
    /// allocation Workpaper if it is absent. Publication takes the saved plan.
    pub fn plan_balance_allocation_with_driver(
        &mut self,
        review: &crate::BalanceAllocationReview,
        expected_digest: [u8; 32],
        approvals: Vec<fa_model::ApprovalRef>,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::PostPlan> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.plan_balance_allocation_mode(
            &purposes,
            review,
            expected_digest,
            approvals,
            capability,
            true,
        )))
    }

    /// Record an approval from a restored source-bound balance allocation review.
    pub fn approve_balance_allocation(
        &mut self,
        review: &crate::BalanceAllocationReview,
        expected_digest: [u8; 32],
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_journal::Approved> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.approve_balance_allocation(
            &purposes,
            review,
            expected_digest,
            capability,
        )))
    }

    /// Prepare a single-leg open-item settlement against the current HEAD snapshot.
    pub fn prepare_settlement(
        &mut self,
        request: crate::SettlementPostRequest,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::PreparedSettlement> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.prepare_settlement(&purposes, request, capability)))
    }

    /// Prepare and rehearse a single-leg open-item settlement through the real kernel.
    pub fn plan_settlement(
        &mut self,
        request: crate::SettlementPostRequest,
        approvals: Vec<fa_model::ApprovalRef>,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::SettlementPostPlan> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.plan_settlement(
            &purposes,
            request,
            approvals,
            capability,
        )))
    }

    /// Rehearse an exact prepared single-leg settlement through the real kernel.
    pub fn plan_prepared_settlement(
        &mut self,
        prepared: crate::PreparedSettlement,
        approvals: Vec<fa_model::ApprovalRef>,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::SettlementPostPlan> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.plan_prepared_settlement(
            &purposes,
            prepared,
            approvals,
            capability,
        )))
    }

    /// Revalidate a saved single-leg settlement review against current HEAD.
    pub fn refresh_settlement_review(
        &mut self,
        review: &crate::SettlementReview,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::PreparedSettlement> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.refresh_settlement_review(&purposes, review, capability)))
    }

    /// Revalidate a saved single-leg settlement review and rehearse through the real kernel.
    pub fn plan_settlement_review(
        &mut self,
        review: &crate::SettlementReview,
        approvals: Vec<fa_model::ApprovalRef>,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::SettlementPostPlan> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.plan_settlement_review(
            &purposes,
            review,
            approvals,
            capability,
        )))
    }

    /// Record an approval of an exact saved single-leg settlement review.
    pub fn approve_settlement_review(
        &mut self,
        review: &crate::SettlementReview,
        expected_review_digest: [u8; 32],
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_journal::Approved> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.approve_settlement_review(
            &purposes,
            review,
            expected_review_digest,
            capability,
        )))
    }

    /// Prepare client signing for a saved single-payment settlement after
    /// validating its current open-item basis. No approval is published.
    pub fn prepare_settlement_approval_signature(
        &mut self,
        review: &crate::SettlementReview,
        expected_review_digest: [u8; 32],
        capability: &fa_policy::Capability,
    ) -> Outcome<ApprovalSigningRequest> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.prepare_settlement_approval_signature(
            &purposes, review, expected_review_digest, capability,
        )))
    }

    /// Recheck the exact saved settlement, then verify and record the
    /// reviewer's detached signature under current authority.
    pub fn approve_settlement_detached(
        &mut self,
        review: &crate::SettlementReview,
        expected_review_digest: [u8; 32],
        capability: &fa_policy::Capability,
        signature: fa_policy::PrincipalSignature,
    ) -> Outcome<fa_journal::Approved> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.approve_settlement_detached(
            &purposes, review, expected_review_digest, capability, signature,
        )))
    }

    /// Prepare a multi-leg open-item settlement group against the current HEAD snapshot.
    pub fn prepare_settlement_group(
        &mut self,
        request: crate::SettlementGroupRequest,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::PreparedSettlementGroup> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.prepare_settlement_group(&purposes, request, capability)))
    }

    /// Prepare and rehearse a multi-leg open-item settlement group through the real kernel.
    pub fn plan_settlement_group(
        &mut self,
        request: crate::SettlementGroupRequest,
        approvals: Vec<fa_model::ApprovalRef>,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::SettlementGroupPostPlan> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.plan_settlement_group(
            &purposes,
            request,
            approvals,
            capability,
        )))
    }

    /// Rehearse an exact prepared multi-leg settlement group through the real kernel.
    pub fn plan_prepared_settlement_group(
        &mut self,
        prepared: crate::PreparedSettlementGroup,
        approvals: Vec<fa_model::ApprovalRef>,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::SettlementGroupPostPlan> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.plan_prepared_settlement_group(
            &purposes,
            prepared,
            approvals,
            capability,
        )))
    }

    /// Revalidate a saved multi-leg settlement group review against current HEAD.
    pub fn refresh_settlement_group_review(
        &mut self,
        review: &crate::SettlementGroupReview,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::PreparedSettlementGroup> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.refresh_settlement_group_review(&purposes, review, capability)))
    }

    /// Revalidate a saved multi-leg settlement group review and rehearse through the real kernel.
    pub fn plan_settlement_group_review(
        &mut self,
        review: &crate::SettlementGroupReview,
        approvals: Vec<fa_model::ApprovalRef>,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::SettlementGroupPostPlan> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.plan_settlement_group_review(
            &purposes,
            review,
            approvals,
            capability,
        )))
    }

    /// Record an approval of an exact saved multi-leg settlement group review.
    pub fn approve_settlement_group_review(
        &mut self,
        review: &crate::SettlementGroupReview,
        expected_review_digest: [u8; 32],
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_journal::Approved> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.approve_settlement_group_review(
            &purposes,
            review,
            expected_review_digest,
            capability,
        )))
    }

    /// Prepare the reviewer's signing request for the complete settlement group.
    pub fn prepare_settlement_group_approval_signature(
        &mut self,
        review: &crate::SettlementGroupReview,
        expected_review_digest: [u8; 32],
        capability: &fa_policy::Capability,
    ) -> Outcome<ApprovalSigningRequest> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.prepare_settlement_group_approval_signature(
            &purposes, review, expected_review_digest, capability,
        )))
    }

    /// Check every group allocation, then record one signature over the complete entry.
    pub fn approve_settlement_group_detached(
        &mut self,
        review: &crate::SettlementGroupReview,
        expected_review_digest: [u8; 32],
        capability: &fa_policy::Capability,
        signature: fa_policy::PrincipalSignature,
    ) -> Outcome<fa_journal::Approved> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.approve_settlement_group_detached(
            &purposes, review, expected_review_digest, capability, signature,
        )))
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

impl ReadScope<'_> {
    /// The capability these reads are admitted under.
    #[must_use]
    pub fn capability(&self) -> &fa_policy::Capability {
        self.authority.capability()
    }

    fn checkpoint(&self) -> Result<(), BookError> {
        self.purposes
            .query()
            .checkpoint()
            .map_err(BookError::Context)
    }

    /// Re-admit the original capability on its current source. A historical
    /// replay's issuance and revocation rows never substitute for this check.
    fn admit_current_source(&self) -> Outcome<()> {
        self.checkpoint()?;
        let capability = self.authority.capability();
        Ok(self
            .authority_source
            .read_scope(capability.holder(), capability)?
            .map(|_| ()))
    }

    /// Admit the recorded selector before resolving the observed frontier.
    /// Callers still check the report's remaining reach at that frontier.
    fn frontier(&self, known_at: Option<CommitSeq>) -> Outcome<CommitSeq> {
        self.checkpoint()?;
        let observes = known_at.map_or(fa_policy::Observes::Head, fa_policy::Observes::At);
        if let Err(denial) = fa_policy::admit::reach_recorded(self.capability(), observes) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        let seq = match known_at {
            Some(seq) => seq,
            None => with_store!(&self.book.store, core => core.head(&self.purposes))?,
        };
        Ok(Ok(seq))
    }

    /// Validate `coordinate.branch` and resolve `coordinate.known_at` without
    /// bypassing authorization or observing storage before admission.
    fn resolve_coordinate_known_at(&self, coordinate: &crate::Coordinate) -> Outcome<CommitSeq> {
        self.checkpoint()?;
        if !std::ptr::eq(self.book, self.authority_source)
            && let Err(refusal) = self.admit_current_source()?
        {
            return Ok(Err(refusal));
        }
        if !coordinate.is_trunk() {
            return Ok(Err(fa_journal::Refusal::new(
                fa_journal::refusal::code::CLASS_NOT_IMPLEMENTED,
                fa_journal::exit::REFUSAL,
                format!(
                    "branch `{}` cannot be read directly from a trunk Book handle in the interim branch posture",
                    coordinate.branch.to_hex()
                ),
                "plan §4.8, Appendix H R-BR (non-trunk coordinates use materialized drafts or scenario replays)",
                "use Id128::TRUNK for trunk reads, or materialize the draft/scenario into a scratch replay book first",
            )));
        }
        match coordinate.known_at {
            crate::SystemSelector::Head => self.frontier(None),
            crate::SystemSelector::AsOfSeq(seq) => self.frontier(Some(seq)),
            crate::SystemSelector::AsOfTime(utc_ns) => {
                // Resolving an instant inspects book-wide TimeEvidence ticks;
                // require whole-book admission at current head BEFORE scanning.
                let head = match self.admit_whole_book(None)? {
                    Ok(head) => head,
                    Err(refusal) => return Ok(Err(refusal)),
                };
                let selection = with_store!(&self.book.store, core => core.query(&self.purposes, |db, book| {
                    Ok(fa_journal::resolve_instant_at(
                        db,
                        &self.purposes.query(),
                        book,
                        utc_ns,
                        Some(head),
                    )?)
                }))?;
                Ok(selection.map(|sel| CommitSeq(sel.resolution.resolved_seq)))
            }
        }
    }

    /// Read a trial balance or effective-range activity at a bitemporal
    /// [`crate::Coordinate`] (`fa-zc5w`, plan §4.8).
    pub fn trial_balance_at_coordinate(
        &self,
        coordinate: &crate::Coordinate,
    ) -> Outcome<TrialBalance> {
        let seq = match self.resolve_coordinate_known_at(coordinate)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        match &coordinate.effective {
            crate::EffectiveSelector::All => {
                if let Err(refusal) = self.admit_whole_book(Some(seq))? {
                    return Ok(Err(refusal));
                }
                let periods = with_store!(&self.book.store, core => core.query(&self.purposes, |db, book| {
                    fa_registers::resolve_known_at(db, Some(seq))?;
                    let mut codes = Vec::new();
                    for row in fa_journal::op_witness::vertices_at(db, seq).map_err(KernelError::from)? {
                        self.purposes.query().checkpoint().map_err(BookError::Context)?;
                        if row.labels.contains(&fa_model::symbols::label::PERIOD) {
                            let period = PeriodRow::decode(&row)?;
                            if period.calendar_id == book.calendar.id {
                                codes.push(period.code);
                            }
                        }
                    }
                    codes.sort();
                    Ok(codes)
                }))?;
                if periods.is_empty() {
                    return Ok(Err(fa_journal::Refusal::new(
                        fa_journal::refusal::code::STRUCTURE,
                        fa_journal::exit::USAGE,
                        "the book has no declared periods at the selected coordinate",
                        "plan §4.8 (EffectiveSelector::All spans declared calendar periods)",
                        "create periods first (fa period create) or select an explicit as-of date",
                    )));
                }
                self.trial_balance_at(&periods, Some(seq))
            }
            crate::EffectiveSelector::Period(code) => {
                self.trial_balance_at(std::slice::from_ref(code), Some(seq))
            }
            crate::EffectiveSelector::Periods(codes) => self.trial_balance_at(codes, Some(seq)),
            crate::EffectiveSelector::Activity(codes) => self.period_activity(codes, Some(seq)),
            crate::EffectiveSelector::AsOf(day)
            | crate::EffectiveSelector::InceptionToDate(day) => self.balance_as_of(*day, Some(seq)),
            crate::EffectiveSelector::Range { start, end } => {
                self.activity_range(*start, *end, Some(seq))
            }
            crate::EffectiveSelector::YearToDate(day) => {
                let calendar = &self.book.context().calendar;
                let fy = match calendar.fiscal_year_of(*day) {
                    Ok(fy) => fy,
                    Err(error) => {
                        return Ok(Err(fa_journal::Refusal::new(
                            fa_journal::refusal::code::STRUCTURE,
                            fa_journal::exit::USAGE,
                            format!(
                                "date {} has no fiscal year in this book's calendar: {error}",
                                day.render()
                            ),
                            "plan §4.8 (EffectiveSelector::YearToDate)",
                            "choose a civil date inside the book's fiscal calendar",
                        )));
                    }
                };
                let fy_periods = match calendar.periods_for_year(fy) {
                    Ok(periods) => periods,
                    Err(error) => {
                        return Ok(Err(fa_journal::Refusal::new(
                            fa_journal::refusal::code::STRUCTURE,
                            fa_journal::exit::USAGE,
                            format!("cannot resolve fiscal year {fy} start date: {error}"),
                            "plan §4.8 (EffectiveSelector::YearToDate)",
                            "choose a civil date inside a valid fiscal year",
                        )));
                    }
                };
                let Some(start) = fy_periods.iter().map(|p| p.start).min() else {
                    return Ok(Err(fa_journal::Refusal::new(
                        fa_journal::refusal::code::STRUCTURE,
                        fa_journal::exit::USAGE,
                        format!("fiscal year {fy} defines no periods"),
                        "plan §4.8 (EffectiveSelector::YearToDate)",
                        "choose a fiscal year with defined periods",
                    )));
                };
                let end_exclusive = match day.succ() {
                    Ok(next) => next,
                    Err(error) => {
                        return Ok(Err(fa_journal::Refusal::new(
                            fa_journal::refusal::code::STRUCTURE,
                            fa_journal::exit::USAGE,
                            format!(
                                "date {} has no exclusive end successor: {error}",
                                day.render()
                            ),
                            "plan §4.8 (EffectiveSelector::YearToDate)",
                            "choose a date strictly before DateDay::MAX",
                        )));
                    }
                };
                self.activity_range(start, end_exclusive, Some(seq))
            }
        }
    }

    /// Activity strictly within half-open `[start, end_exclusive)` under the
    /// scope's authority and caller context (`fa-zc5w`).
    pub fn activity_range(
        &self,
        start: DateDay,
        end_exclusive: DateDay,
        known_at: Option<CommitSeq>,
    ) -> Outcome<TrialBalance> {
        self.checkpoint()?;
        if start >= end_exclusive {
            return Ok(Err(fa_journal::Refusal::new(
                fa_journal::refusal::code::STRUCTURE,
                fa_journal::exit::USAGE,
                format!(
                    "effective range [{}..{}) must have start < end",
                    start.render(),
                    end_exclusive.render(),
                ),
                "plan §4.8 (EffectiveSelector::Range uses half-open [start, end))",
                "supply a strictly earlier start date than end date",
            )));
        }
        let last_included = match end_exclusive.pred() {
            Ok(day) => day,
            Err(error) => {
                return Ok(Err(fa_journal::Refusal::new(
                    fa_journal::refusal::code::STRUCTURE,
                    fa_journal::exit::USAGE,
                    format!("invalid range end {}: {error}", end_exclusive.render()),
                    "plan §4.8 (EffectiveSelector::Range)",
                    "supply a valid civil end date",
                )));
            }
        };
        let seq = match self.admit_as_of(last_included, known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if let Err(refusal) = self.authority.as_of(seq, start) {
            return Ok(Err(refusal));
        }
        let report = with_store!(&self.book.store, core => core.query(&self.purposes, |db, book| {
            Ok(fa_registers::activity_range_with_context(
                db,
                &self.purposes.query(),
                book,
                start,
                end_exclusive,
                Some(seq),
            )?)
        }))?;
        Ok(Ok(report))
    }

    /// Explain one leaf account's balance at a bitemporal [`crate::Coordinate`]
    /// (`fa-zc5w`). Requires `EffectiveSelector::Period(code)`.
    pub fn explain_balance_at_coordinate(
        &self,
        account: VId,
        coordinate: &crate::Coordinate,
    ) -> Outcome<BalanceExplanation> {
        let seq = match self.resolve_coordinate_known_at(coordinate)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let crate::EffectiveSelector::Period(code) = &coordinate.effective else {
            return Ok(Err(fa_journal::Refusal::new(
                fa_journal::refusal::code::STRUCTURE,
                fa_journal::exit::USAGE,
                "explain_balance_at_coordinate requires EffectiveSelector::Period(code)",
                "plan §4.8, §15.3 (balance explanations address one named period)",
                "pass Coordinate::period(\"<code>\") (with optional SystemSelector)",
            )));
        };
        self.explain_balance(account, code, Some(seq))
    }

    /// Read one entry at a bitemporal [`crate::Coordinate`] (`fa-zc5w`).
    /// Requires `EffectiveSelector::All` because an entry's effective date is
    /// only known once read.
    pub fn read_entry_at_coordinate(
        &self,
        vid: VId,
        coordinate: &crate::Coordinate,
    ) -> Outcome<Option<(Entry, CommitSeq)>> {
        let seq = match self.resolve_coordinate_known_at(coordinate)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if coordinate.effective != crate::EffectiveSelector::All {
            return Ok(Err(fa_journal::Refusal::new(
                fa_journal::refusal::code::STRUCTURE,
                fa_journal::exit::USAGE,
                "read_entry_at_coordinate requires EffectiveSelector::All",
                "plan §4.8, doctrine 8 (an entry's effective date is only known after observation)",
                "use EffectiveSelector::All with a whole-book read capability",
            )));
        }
        self.read_entry(vid, Some(seq))
    }

    /// [`Book::read_entry`] at a recorded frontier: a `periods` or
    /// `effective` caveat refuses it (the entry's period is known only once
    /// read), and the read goes through the snapshot at the frontier, so an
    /// entry recorded later is never loaded or decoded. Current issuance,
    /// expiry and revocation are rechecked against the authority source before
    /// observing the target, which may be its historical scenario replay.
    pub fn read_entry(
        &self,
        vid: VId,
        known_at: Option<CommitSeq>,
    ) -> Outcome<Option<(Entry, CommitSeq)>> {
        self.checkpoint()?;
        let is_replay = !std::ptr::eq(self.book, self.authority_source);
        if is_replay && let Err(refusal) = self.admit_current_source()? {
            return Ok(Err(refusal));
        }
        let seq = match self.admit_whole_book(known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if !is_replay {
            return with_store!(&self.book.store, core => core.query(&self.purposes, |db, _| {
                Ok(self.authority.read_entry(db, vid, seq)?)
            }));
        }
        with_store!(&self.book.store, core => core.query(&self.purposes, |db, _| {
            Ok(Ok(fa_journal::post::read_entry_at(db, vid, seq)?))
        }))
    }

    /// A functional trial balance over resident, authenticated target history.
    /// Current authority belongs to this scope's source, including when the
    /// target is a scenario fork made before the reader's token was issued.
    /// Like an ordinary functional read, this folds retained base amounts;
    /// it neither certifies the replay nor supplies new valuation inputs.
    pub fn functional_trial_balance(
        &self,
        selection: &crate::TrialBalanceSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::FunctionalTrialBalance> {
        if let Err(refusal) = self.admit_current_source()? {
            return Ok(Err(refusal));
        }
        let at = match self.admit_whole_book(known_at)? {
            Ok(at) => at,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let purposes = self.book.purposes();
        with_store!(&self.book.store, core => core.query(&purposes, |db, book| {
            crate::certificate::context_at(db, book, at)?;
            fa_journal::entry_history::verify_entry_history(db, &purposes, book, Some(at))?;
            crate::functional_trial_balance::report_at_with_context(
                db, &purposes.query(), book, selection, at,
            )
        }))
    }

    /// Consolidate resident target history under the current source's
    /// whole-book read authority. A scenario contributes its fork's group
    /// structure and its rehearsed entries, never current trunk balances.
    pub fn consolidation(
        &self,
        period: &str,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::consolidation::Consolidation> {
        if let Err(refusal) = self.admit_current_source()? {
            return Ok(Err(refusal));
        }
        let at = match self.admit_whole_book(known_at)? {
            Ok(at) => at,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let purposes = self.book.purposes();
        with_store!(&self.book.store, core => core.query(&purposes, |db, book| {
            crate::certificate::context_at(db, book, at)?;
            fa_journal::entry_history::verify_entry_history(db, &purposes, book, Some(at))?;
            crate::consolidation::declared_consolidation_at(db, book, period, at)
        }))
    }

    /// Consolidate resident target history in its shared functional currency.
    /// Every retained valuation is verified before the existing group engine
    /// derives eliminations and noncontrolling interest; no new rate is chosen.
    pub fn functional_consolidation(
        &self,
        period: &str,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::consolidation::FunctionalConsolidation> {
        if let Err(refusal) = self.admit_current_source()? {
            return Ok(Err(refusal));
        }
        let at = match self.admit_whole_book(known_at)? {
            Ok(at) => at,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let purposes = self.book.purposes();
        with_store!(&self.book.store, core => core.query(&purposes, |db, book| {
            crate::certificate::context_at(db, book, at)?;
            fa_journal::entry_history::verify_entry_history(db, &purposes, book, Some(at))?;
            if let Err(refusal) = crate::certificate::verify_functional_sources(
                db, &purposes, book, at,
            )? {
                return Ok(Err(refusal));
            }
            crate::consolidation::declared_functional_consolidation_at(db, book, period, at)
        }))
    }

    /// A built-in functional statement over resident target history. The
    /// original capability is admitted on its current source, even when the
    /// target is a scenario that predates the reader's token.
    pub fn functional_statement(
        &self,
        selection: &crate::StatementSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::Statement> {
        let selection = selection.clone().normalize();
        if !selection.is_canonical() {
            return Ok(Err(crate::statements::invalid(
                "select nonempty, bounded statement periods",
            )));
        }
        let selection = crate::CloseStatementSelection::Functional(selection);
        match self.close_statement(&selection, known_at)? {
            Ok(crate::ReportOutput::FunctionalStatement(statement)) => Ok(Ok(*statement)),
            Ok(_) => Err(KernelError::Corrupt(
                "a scoped functional statement returned another report family".into(),
            )
            .into()),
            Err(refusal) => Ok(Err(refusal)),
        }
    }

    /// An approved native or functional company statement over resident
    /// target history, under the current source's whole-book read authority.
    /// This preserves the selected activation and retained valuation evidence;
    /// it neither certifies the replay nor installs authority in it.
    pub fn custom_statement(
        &self,
        selection: &crate::CustomStatementSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::CustomStatementReport> {
        let selection = crate::CloseStatementSelection::Custom(selection.clone().normalize());
        match self.close_statement(&selection, known_at)? {
            Ok(crate::ReportOutput::CustomStatement(statement)) => Ok(Ok(*statement)),
            Ok(_) => Err(KernelError::Corrupt(
                "a scoped company statement returned another report family".into(),
            )
            .into()),
            Err(refusal) => Ok(Err(refusal)),
        }
    }

    /// Resolve the target history's approved layout after current-source
    /// admission. A token issued after a scenario fork does not have to occur
    /// in that fork's historical authority rows.
    pub fn active_statement_definition(
        &self,
        name: &str,
        day: DateDay,
        known_at: CommitSeq,
    ) -> Outcome<Option<crate::statement_definition::ActivatedStatementDefinition>> {
        if let Err(refusal) = self.admit_current_source()? {
            return Ok(Err(refusal));
        }
        let at = match self.admit_whole_book(Some(known_at))? {
            Ok(at) => at,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let purposes = self.book.purposes();
        with_store!(&self.book.store, core => core.query(&purposes, |db, book| {
            crate::certificate::context_at(db, book, at)?;
            crate::statement_definition::resolve_at(db, &purposes.query(), book, name, day, at)
        }))
    }

    /// Evaluate one close-preview question over resident target history.
    /// Current authority always belongs to the source; the selected target
    /// supplies original activation, chart, entry and valuation evidence only.
    pub(crate) fn close_statement(
        &self,
        selection: &crate::CloseStatementSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::ReportOutput> {
        if let Err(refusal) = self.admit_current_source()? {
            return Ok(Err(refusal));
        }
        let at = match self.admit_whole_book(known_at)? {
            Ok(at) => at,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let purposes = self.book.purposes();
        with_store!(&self.book.store, core => core.query(&purposes, |db, book| {
            crate::certificate::context_at(db, book, at)?;
            fa_journal::entry_history::verify_entry_history(db, &purposes, book, Some(at))?;
            if selection.is_functional()
                && let Err(refusal) = crate::certificate::verify_functional_sources(
                    db, &purposes, book, at,
                )?
            {
                return Ok(Err(refusal));
            }
            match selection {
                crate::CloseStatementSelection::Native(selection) => {
                    Ok(crate::statements::report_at(db, book, selection, at)?
                        .map(|report| crate::ReportOutput::Statement(Box::new(report))))
                }
                crate::CloseStatementSelection::Functional(selection) => {
                    Ok(crate::statements::report_functional_at(db, book, selection, at)?
                        .map(|report| crate::ReportOutput::FunctionalStatement(Box::new(report))))
                }
                crate::CloseStatementSelection::Custom(selection) => {
                    Ok(crate::custom_statement::report_at(db, &purposes.query(), book, selection, at)?
                        .map(|report| crate::ReportOutput::CustomStatement(Box::new(report))))
                }
            }
        }))
    }

    /// A complete summary trial balance under this scope's current source
    /// authority. The fold uses only the query target's historical chart and
    /// entries, at the admitted target sequence.
    pub fn summary_trial_balance(
        &self,
        request: &crate::SummaryRequest,
    ) -> Outcome<crate::SummaryTrialBalance> {
        self.checkpoint()?;
        if std::ptr::eq(self.book, self.authority_source) {
            return with_store!(&self.book.store, core => core.summary_trial_balance(
                &self.purposes,
                self.capability().holder(),
                self.capability(),
                request,
            ));
        }
        if let Err(refusal) = self.admit_current_source()? {
            return Ok(Err(refusal));
        }
        let at = match self.admit_whole_book(request.known_at)? {
            Ok(at) => at,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let mut selected = request.clone();
        selected.known_at = Some(at);
        with_store!(&self.book.store, core => core.summary_trial_balance_admitted(
            &self.purposes, &selected,
        ))
    }

    /// A native roll-forward at the admitted target sequence, using the
    /// unchanged capability's current authority on its source book.
    pub fn roll_forward(&self, request: &crate::RollForwardRequest) -> Outcome<crate::RollForward> {
        self.checkpoint()?;
        if std::ptr::eq(self.book, self.authority_source) {
            return with_store!(&self.book.store, core => core.roll_forward(
                &self.purposes,
                self.capability().holder(),
                self.capability(),
                request,
            ));
        }
        if let Err(refusal) = self.admit_current_source()? {
            return Ok(Err(refusal));
        }
        let at = match self.admit_whole_book(request.known_at)? {
            Ok(at) => at,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let mut selected = request.clone();
        selected.known_at = Some(at);
        with_store!(&self.book.store, core => core.roll_forward_admitted(&self.purposes, &selected))
    }

    /// Detailed native movements from the target replay under this scope's
    /// current source authority. No scratch issuance is imported or trusted.
    pub fn general_ledger(
        &self,
        request: &crate::RollForwardRequest,
    ) -> Outcome<crate::GeneralLedger> {
        self.checkpoint()?;
        if std::ptr::eq(self.book, self.authority_source) {
            return with_store!(&self.book.store, core => core.general_ledger(
                &self.purposes,
                self.capability().holder(),
                self.capability(),
                request,
            ));
        }
        if let Err(refusal) = self.admit_current_source()? {
            return Ok(Err(refusal));
        }
        let at = match self.admit_whole_book(request.known_at)? {
            Ok(at) => at,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let mut selected = request.clone();
        selected.known_at = Some(at);
        with_store!(&self.book.store, core => core.general_ledger_admitted(&self.purposes, &selected))
    }

    /// Classify native cash movements from this scope's admitted ledger.
    pub fn cash_flow(
        &self,
        request: &crate::RollForwardRequest,
        definition: &crate::CashFlowDefinition,
    ) -> Outcome<crate::CashFlow> {
        let source = match self.general_ledger(request)? {
            Ok(source) => source,
            Err(refusal) => return Ok(Err(refusal)),
        };
        source.classify_cash_flow(&self.purposes.query(), definition)
    }

    /// Split native cash movements from this scope's admitted ledger.
    pub fn split_cash_flow(
        &self,
        request: &crate::RollForwardRequest,
        definition: &crate::cash_flow_split::CashFlowSplitDefinition,
    ) -> Outcome<crate::cash_flow_split::SplitCashFlow> {
        let source = match self.general_ledger(request)? {
            Ok(source) => source,
            Err(refusal) => return Ok(Err(refusal)),
        };
        source.split_cash_flow(&self.purposes.query(), definition)
    }

    /// Classify native cash movements with the historical counterpart entries.
    pub fn cash_flow_with_policy(
        &self,
        request: &crate::RollForwardRequest,
        policy: &crate::cash_flow_policy::CashFlowPolicy,
    ) -> Outcome<crate::cash_flow_policy::PolicyCashFlow> {
        let ledger = match self.general_ledger(request)? {
            Ok(ledger) => ledger,
            Err(refusal) => return Ok(Err(refusal)),
        };
        with_store!(&self.book.store, core => core.project_cash_flow_policy(
            &self.purposes, ledger, policy,
        ))
    }

    /// Resolve the applicable policy from this scope's observed history.
    pub fn active_cash_flow_policy(
        &self,
        name: &str,
        from: DateDay,
        through: DateDay,
        at: CommitSeq,
    ) -> Outcome<Option<crate::cash_flow_policy_activation::ActivatedCashFlowPolicy>> {
        self.checkpoint()?;
        if let Err(refusal) = self.admit_whole_book(Some(at))? {
            return Ok(Err(refusal));
        }
        with_store!(&self.book.store, core => core.query(&self.purposes, |db, book| {
            crate::cash_flow_policy_activation::resolve_at(
                db, &self.purposes.query(), book, name, from, through, at,
            )
        }))
    }

    /// Reconcile income and adjustments from the same observed prefix as cash.
    pub fn indirect_cash_flow(
        &self,
        request: &crate::IndirectCashFlowRequest,
    ) -> Outcome<crate::IndirectCashFlow> {
        self.checkpoint()?;
        if std::ptr::eq(self.book, self.authority_source) {
            return with_store!(&self.book.store, core => core.indirect_cash_flow(
                &self.purposes, self.capability().holder(), self.capability(), request,
            ));
        }
        let ledger = match self.general_ledger(&request.cash)? {
            Ok(ledger) => ledger,
            Err(refusal) => return Ok(Err(refusal)),
        };
        with_store!(&self.book.store, core => core.indirect_cash_flow_from_ledger(
            &self.purposes, ledger, request,
        ))
    }

    /// Admit a native report at its recorded frontier under the scope
    /// caveats, before its query is constructed, and return the frontier.
    /// Stock balances run from inception, so a trial balance reaches every
    /// period through its latest selected one (a `periods` caveat refuses
    /// it; an `effective` caveat admits it only through that period's last
    /// day); period activity and an explanation reach exactly their
    /// periods; open items reach the whole book. A statement's or a
    /// regulatory schedule's columns, current and comparative, reach what
    /// their basis folds: a stock basis
    /// is a balance through the latest of them, an activity basis exactly
    /// their periods.
    pub fn admit_report(
        &self,
        selection: &crate::ReportSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<CommitSeq> {
        use crate::{ReportSelection, TrialBalanceSelection};
        fn codes(periods: &[String]) -> Vec<&str> {
            periods.iter().map(String::as_str).collect()
        }
        let seq = match self.frontier(known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let book = self.book.context();
        let admitted = match selection {
            ReportSelection::TrialBalance(TrialBalanceSelection::Periods(periods)) => {
                self.authority.stock_through(book, seq, &codes(periods))
            }
            ReportSelection::TrialBalance(TrialBalanceSelection::Activity(periods)) => {
                self.authority.periods(book, seq, &codes(periods))
            }
            ReportSelection::TrialBalance(TrialBalanceSelection::AsOf(day)) => {
                self.authority.as_of(seq, *day)
            }
            ReportSelection::ExplainBalance { period, .. } => {
                self.authority.periods(book, seq, &[period.as_str()])
            }
            ReportSelection::Statement(_) | ReportSelection::RegulatorySchedule(_) => {
                let Some((kind, periods, comparative)) = selection.statement_columns() else {
                    return Err(BookError::Kernel(fa_journal::KernelError::Corrupt(
                        "a statement selection lacks its statement columns".into(),
                    )));
                };
                let mut reached = codes(periods);
                reached.extend(codes(comparative));
                match kind.basis() {
                    fa_statements::Basis::Stock => {
                        self.authority.stock_through(book, seq, &reached)
                    }
                    fa_statements::Basis::Activity => self.authority.periods(book, seq, &reached),
                }
            }
            // A dimension filter crosses accounts and periods: a scoped
            // capability is refused, never filtered.
            ReportSelection::OpenItems { .. }
            | ReportSelection::CustomStatement(_)
            | ReportSelection::FunctionalStatement(_)
            | ReportSelection::FunctionalTrialBalance(_)
            | ReportSelection::FunctionalDimensionTrialBalance { .. }
            | ReportSelection::Consolidation { .. }
            | ReportSelection::FunctionalConsolidation { .. }
            | ReportSelection::DeclaredConsolidation { .. }
            | ReportSelection::DeclaredFunctionalConsolidation { .. }
            | ReportSelection::DimensionTrialBalance { .. } => self.authority.whole_book(seq),
        };
        Ok(admitted.map(|()| seq))
    }

    /// Admit a stock read as of civil `day` (every period that starts by
    /// then, such as an open-items snapshot): a `periods` caveat refuses it.
    pub fn admit_as_of(&self, day: DateDay, known_at: Option<CommitSeq>) -> Outcome<CommitSeq> {
        let seq = match self.frontier(known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(self.authority.as_of(seq, day).map(|()| seq))
    }

    /// Admit a read of exactly the periods `codes` (a period's history, or
    /// one register in it) at its recorded frontier.
    pub fn admit_periods(&self, codes: &[&str], known_at: Option<CommitSeq>) -> Outcome<CommitSeq> {
        let seq = match self.frontier(known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(self
            .authority
            .periods(self.book.context(), seq, codes)
            .map(|()| seq))
    }

    /// One period's metadata at an admitted frontier. The selected period
    /// is judged before its point read; no current or unrelated period rows
    /// are loaded while resolving a historical report's effective boundary.
    pub fn period_at(&self, code: &str, known_at: Option<CommitSeq>) -> Outcome<Option<PeriodRow>> {
        self.checkpoint()?;
        let seq = match self.admit_periods(&[code], known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        with_store!(&self.book.store, core => core.query(&self.purposes, |db, book| {
            let row = db
                .vertex_at(fa_model::period_vid(&book.calendar.id, code), seq)
                .map_err(KernelError::from)?;
            let period = row
                .filter(|row| row.labels.contains(&fa_model::symbols::label::PERIOD))
                .map(|row| PeriodRow::decode(&row))
                .transpose()?;
            Ok(Ok(period))
        }))
    }

    /// The chart at an admitted frontier, judged as a stock read as of civil
    /// `day` (the reach of [`Self::admit_as_of`]): an as-of reader inside an
    /// `effective` caveat sees the account rows its snapshot relies on (an
    /// audit sample's normal side) without being admitted to the whole book.
    pub fn accounts_as_of(
        &self,
        day: DateDay,
        known_at: Option<CommitSeq>,
    ) -> Outcome<Vec<AccountRow>> {
        self.checkpoint()?;
        let seq = match self.admit_as_of(day, known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        self.chart_accounts_at(seq)
    }

    /// Accounts of the observed book at a whole-book read frontier.
    pub fn accounts_at(&self, known_at: CommitSeq) -> Outcome<Vec<AccountRow>> {
        let seq = match self.admit_whole_book(Some(known_at))? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        self.chart_accounts_at(seq)
    }

    fn chart_accounts_at(&self, seq: CommitSeq) -> Outcome<Vec<AccountRow>> {
        with_store!(&self.book.store, core => core.query(&self.purposes, |db, book| {
            if seq > db.frontier().map_err(KernelError::from)? {
                return Ok(Err(fa_journal::Refusal::new(
                    fa_journal::refusal::code::STRUCTURE,
                    fa_journal::exit::USAGE,
                    "chart history cannot select a future recorded sequence",
                    "plan §4.3 (journaled chart history)",
                    "select an existing recorded sequence",
                )));
            }
            let chart = fa_journal::chart::read_at(db, book, seq)?;
            let mut accounts: Vec<_> = chart.accounts().values().cloned().collect();
            accounts.sort_by(|left, right| left.code.cmp(&right.code));
            Ok(Ok(accounts))
        }))
    }

    /// Account roles and the frontier they were read at. A replay uses the
    /// roles in its observed history under the authority of its source.
    pub fn account_roles(
        &self,
        known_at: Option<CommitSeq>,
    ) -> Outcome<(CommitSeq, crate::account_role::AccountRoles)> {
        let at = match self.admit_whole_book(known_at)? {
            Ok(at) => at,
            Err(refusal) => return Ok(Err(refusal)),
        };
        with_store!(&self.book.store, core => core.query(&self.purposes, |db, book| {
            let head = db.frontier().map_err(KernelError::from)?;
            if at > head {
                return Ok(Err(fa_journal::Refusal::new(
                    fa_journal::refusal::code::STRUCTURE,
                    fa_journal::exit::USAGE,
                    format!("known-at {} is beyond the book head {}", at.0, head.0),
                    "plan §7.5 (recorded/effective report coordinates)",
                    "select a retained known-at frontier at or before the book head",
                )));
            }
            Ok(Ok((at, fa_journal::account_roles_at(db, book, at)?)))
        }))
    }

    /// Admit a read of the whole book at its recorded frontier: an entry,
    /// its lineage or its evidence, whose period is known only once read.
    /// A historical-only capability must select an explicit recorded prefix.
    pub fn admit_whole_book(&self, known_at: Option<CommitSeq>) -> Outcome<CommitSeq> {
        self.checkpoint()?;
        if let Some(seq) = known_at {
            return Ok(self.authority.whole_book(seq).map(|()| seq));
        }
        if let Err(denial) =
            fa_policy::reach(self.capability(), &fa_policy::Reach::whole_book(true), None)
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        self.frontier(None)
    }

    /// Compare effective-date aging and stock at one frontier of the observed book.
    pub fn reconcile_effective_date_aging(
        &self,
        request: &crate::AgingReconciliationRequest,
    ) -> Outcome<crate::AgingReconciliation> {
        let head = match self.admit_whole_book(None)? {
            Ok(head) => head,
            Err(refusal) => return Ok(Err(refusal)),
        };
        with_store!(&self.book.store, core =>
            core.reconcile_effective_date_aging_admitted(&self.purposes, head, request)
        )
    }

    /// Compare contractual aging and stock at one frontier of the observed book.
    pub fn reconcile_due_date_aging(
        &self,
        request: &crate::AgingReconciliationRequest,
    ) -> Outcome<crate::DueDateAgingReconciliation> {
        let head = match self.admit_whole_book(None)? {
            Ok(head) => head,
            Err(refusal) => return Ok(Err(refusal)),
        };
        with_store!(&self.book.store, core =>
            core.reconcile_due_date_aging_admitted(&self.purposes, head, request)
        )
    }

    /// Compare all selected leaves against stock at one frontier of the observed book.
    pub fn reconcile_aging_portfolio(
        &self,
        request: &crate::aging::portfolio::AgingPortfolioRequest,
    ) -> Outcome<crate::aging::portfolio::AgingPortfolio> {
        let head = match self.admit_whole_book(None)? {
            Ok(head) => head,
            Err(refusal) => return Ok(Err(refusal)),
        };
        with_store!(&self.book.store, core =>
            core.reconcile_aging_portfolio_admitted(&self.purposes, head, request)
        )
    }

    /// The book's genesis specification at an admitted recorded frontier.
    /// Historical readers use this for defaults such as the base unit instead
    /// of loading the current Book row after admitting an earlier prefix.
    pub fn spec_at(&self, known_at: Option<CommitSeq>) -> Outcome<Option<BookSpec>> {
        self.checkpoint()?;
        let seq = match self.admit_whole_book(known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        with_store!(&self.book.store, core => core.query(&self.purposes, |db, book| {
            let Some(row) = db
                .vertex_at(fa_journal::rows::book_root(), seq)
                .map_err(KernelError::from)?
                .filter(|row| row.labels.contains(&fa_model::symbols::label::BOOK))
            else {
                return Ok(Ok(None));
            };
            let payload = fa_journal::rows::bytes(
                &row,
                fa_model::symbols::property::FA_PAYLOAD,
                "book._fa_payload",
            )?;
            let spec = BookSpec::decode(&payload)?;
            if spec.book_id != book.book_id {
                return Err(KernelError::Corrupt(
                    "historical Book specification belongs to another book".into(),
                ).into());
            }
            Ok(Ok(Some(spec)))
        }))
    }

    /// [`Book::explain_balance`] under the scope caveats: it reaches its one
    /// period.
    pub fn explain_balance(
        &self,
        account: VId,
        period_code: &str,
        known_at: Option<CommitSeq>,
    ) -> Outcome<BalanceExplanation> {
        self.checkpoint()?;
        let selection = crate::ReportSelection::ExplainBalance {
            account,
            period: period_code.to_string(),
        };
        let seq = match self.admit_report(&selection, known_at)? {
            Ok(seq) => seq,
            Err(r) => return Ok(Err(r)),
        };
        Ok(Ok(
            with_store!(&self.book.store, core => core.query(&self.purposes, |db, book| {
                Ok(fa_registers::explain_balance_with_context(
                    db,
                    &self.purposes.query(),
                    book,
                    account,
                    period_code,
                    Some(seq),
                )?)
            }))?,
        ))
    }

    /// The authorized head trial balance and its actual serving basis.
    /// Admission precedes the maintained read; the scope's immutable book
    /// borrow prevents a publication between those operations. This reads
    /// resident history only and never loads history or repairs a cache.
    /// Inspecting the delta window requires whole-book authority; a narrower
    /// admitted report uses its literal fixed-prefix path instead.
    pub fn trial_balance_served(
        &self,
        periods: &[String],
    ) -> Outcome<(TrialBalance, fa_registers::Served)> {
        self.trial_balance_served_at(periods, None)
    }

    /// An authorized trial balance at one recorded frontier, with its actual
    /// serving basis. Historical metadata, cells, checkpoints and tail all
    /// use the admitted sequence; later cache maintenance cannot change it.
    /// A known-at ceiling permits this historical path without admitting the
    /// current head. Narrower account, period or effective scopes retain the
    /// literal path, which does not inspect the global register window.
    pub fn trial_balance_served_at(
        &self,
        periods: &[String],
        known_at: Option<CommitSeq>,
    ) -> Outcome<(TrialBalance, fa_registers::Served)> {
        self.checkpoint()?;
        let selection = crate::TrialBalanceSelection::Periods(periods.to_vec());
        let seq = match self.admit_report(&selection.into(), known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if let Err(refusal) = self.authority.whole_book(seq) {
            let report = with_store!(&self.book.store, core => core.query(&self.purposes, |db, book| {
                Ok(fa_registers::trial_balance_at_with_context(
                    db,
                    &self.purposes.query(),
                    book,
                    periods,
                    Some(seq),
                )?)
            }))?;
            return Ok(Ok((
                report,
                fa_registers::Served::Literal(format!(
                    "this capability cannot inspect the register window ({}: {}); the read folds the journal",
                    refusal.code, refusal.message
                )),
            )));
        }
        Ok(Ok(
            with_store!(&self.book.store, core => core.trial_balance_served_at(
                &self.purposes, periods, Some(seq),
            ))?,
        ))
    }

    /// [`Book::trial_balance_at`] under the scope caveats (see
    /// [`Self::admit_report`]). Maintained cells or checkpoints at the selected
    /// frontier supply an exact tail when available; otherwise the journal
    /// is folded literally at that same frontier.
    pub fn trial_balance_at(
        &self,
        periods: &[String],
        known_at: Option<CommitSeq>,
    ) -> Outcome<TrialBalance> {
        Ok(self
            .trial_balance_served_at(periods, known_at)?
            .map(|(report, _)| report))
    }

    /// [`Book::balance_as_of`] under the scope caveats: it reaches every
    /// period that starts by `day`, so a `periods` caveat refuses it.
    pub fn balance_as_of(
        &self,
        day: DateDay,
        known_at: Option<CommitSeq>,
    ) -> Outcome<TrialBalance> {
        Ok(self
            .balance_as_of_served(day, known_at)?
            .map(|(report, _)| report))
    }

    /// The authorized civil-date report and its serving basis at the admitted
    /// frontier. Effective-date caveats can permit the literal report while
    /// denying access to the whole-book register window.
    pub fn balance_as_of_served(
        &self,
        day: DateDay,
        known_at: Option<CommitSeq>,
    ) -> Outcome<(TrialBalance, fa_registers::Served)> {
        self.checkpoint()?;
        let seq = match self.admit_as_of(day, known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if let Err(refusal) = self.authority.whole_book(seq) {
            let report = with_store!(&self.book.store, core => core.query(&self.purposes, |db, book| {
                Ok(fa_registers::balance_as_of_with_context(
                    db,
                    &self.purposes.query(),
                    book,
                    day,
                    Some(seq),
                )?)
            }))?;
            return Ok(Ok((
                report,
                fa_registers::Served::Literal(format!(
                    "this capability cannot inspect the register window ({}: {}); the read folds the journal",
                    refusal.code, refusal.message
                )),
            )));
        }
        Ok(Ok(
            with_store!(&self.book.store, core => core.balance_as_of_served(&self.purposes, day, Some(seq)))?,
        ))
    }

    /// Authorized activity at HEAD, with the actual cache cursor and tail
    /// or the reason for a literal fallback. Only the selected periods are
    /// admitted. Like [`Self::trial_balance_served`], this loads no history
    /// and cannot repair or advance a cache. A period or effective-date caveat
    /// uses the admitted literal report without inspecting the global window.
    pub fn period_activity_served(
        &self,
        periods: &[String],
    ) -> Outcome<(TrialBalance, fa_registers::Served)> {
        self.period_activity_served_at(periods, None)
    }

    /// Authorized activity at one recorded frontier, including historical
    /// reads admitted by a known-at ceiling. The cache and its exact tail are
    /// pinned to that sequence. Missing or damaged retained cache state uses
    /// the literal fold; reading neither advances nor repairs the cache.
    pub fn period_activity_served_at(
        &self,
        periods: &[String],
        known_at: Option<CommitSeq>,
    ) -> Outcome<(TrialBalance, fa_registers::Served)> {
        self.checkpoint()?;
        let selection = crate::TrialBalanceSelection::Activity(periods.to_vec());
        let seq = match self.admit_report(&selection.into(), known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if let Err(refusal) = self.authority.whole_book(seq) {
            let report = with_store!(&self.book.store, core => core.query(&self.purposes, |db, book| {
                Ok(fa_registers::period_activity_with_context(
                    db,
                    &self.purposes.query(),
                    book,
                    periods,
                    Some(seq),
                )?)
            }))?;
            return Ok(Ok((
                report,
                fa_registers::Served::Literal(format!(
                    "this capability cannot inspect the register window ({}: {}); the read folds the journal",
                    refusal.code, refusal.message
                )),
            )));
        }
        Ok(Ok(
            with_store!(&self.book.store, core => core.period_activity_served_at(
                &self.purposes, periods, Some(seq),
            ))?,
        ))
    }

    /// [`Book::period_activity`] under the scope caveats: it reaches exactly
    /// the selected periods. Both head and historical reads use exact
    /// maintained state when the authority and retained history permit it.
    pub fn period_activity(
        &self,
        periods: &[String],
        known_at: Option<CommitSeq>,
    ) -> Outcome<TrialBalance> {
        Ok(self
            .period_activity_served_at(periods, known_at)?
            .map(|(report, _)| report))
    }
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

mod source_intake;

#[cfg(test)]
mod tests;
