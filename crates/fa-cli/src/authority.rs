//! Authority fixed by trusted launch configuration or an issued holder token.
//!
//! MCP uses the bounded Agent/Preparer launch ceiling (fa-23r). Ordinary CLI
//! and daemon requests can additionally bind an explicitly issued Human
//! operator token. Both postures retain the exact capability and fixed paths;
//! no request argument supplies authority or changes its posture.

use std::path::{Component, Path, PathBuf};

use fa_model::principal_vid;
/// The holder token an issued capability is presented with (fa-v62), for
/// hosts that bind a session to one (`fa-mcp --token`).
pub use fa_policy::CapabilityToken;
use fa_policy::{Capability, Op, Profile};
use fgdb_types::VId;

use crate::json::{Json, obj, s};

mod members;
pub use members::MemberAccess;
pub(crate) use members::MemberGrant;

/// The two launch templates supported before journaled issuance lands.
/// Preparer is a bounded Human template; it is not an unrestricted Human
/// or System profile. An explicit grant list selects from the ceiling.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LaunchProfile {
    #[default]
    Agent,
    Preparer,
}

impl LaunchProfile {
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "agent" => Some(Self::Agent),
            "preparer" => Some(Self::Preparer),
            _ => None,
        }
    }

    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Agent => "agent",
            Self::Preparer => "preparer",
        }
    }

    #[must_use]
    pub fn ceiling(self) -> &'static [Op] {
        match self {
            Self::Agent => &[
                Op::Read,
                Op::Post,
                Op::Verify,
                Op::Reconcile,
                Op::Produce,
                Op::PartialView,
            ],
            Self::Preparer => &[
                Op::Read,
                Op::Post,
                Op::PostSoftclosed,
                Op::Verify,
                Op::Reconcile,
                Op::Produce,
                Op::PartialView,
                Op::Maintain,
            ],
        }
    }

    fn kernel_profile(self) -> Profile {
        match self {
            Self::Agent => Profile::Agent,
            Self::Preparer => Profile::Human,
        }
    }
}

/// Kept out of request arguments and token bytes. Only a Human token that
/// cannot be admitted by MCP can select the operator confirmation posture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SessionPosture {
    Mcp,
    HumanOperator,
}

/// One principal, book, key path and capability for the host's lifetime.
/// Paths are fixed against the launch working directory, so a tool's file
/// context cannot change which book or key file is opened.
#[derive(Clone, Debug)]
pub struct LaunchAuthority {
    book: PathBuf,
    keys: Option<PathBuf>,
    files: Option<PathBuf>,
    /// Why an `fa --token` session has no files root although it has a
    /// working directory: that directory lies inside a book (fa-1ws6).
    files_withheld: Option<String>,
    /// Whether `files` was named at launch (`fa-mcp --files`) rather than
    /// taken from the working directory `fa --token` runs in (fa-smz9). Only
    /// a named root travels to the book's fad, which then resolves the
    /// session's paths in it instead of its own `--files-root`.
    files_named: bool,
    principal: String,
    profile: LaunchProfile,
    posture: SessionPosture,
    capability: Capability,
    /// The issued capability's commitment when the session is bound to a
    /// holder's token (`fa-mcp --token`, bead fa-v62), not to a template.
    issued: Option<[u8; 32]>,
    /// That token, which a session presents to the book's fad (fa-r3q).
    token: Option<CapabilityToken>,
    /// The file `fa --token` read it from, canonical. Data only: `fa doctor`
    /// looks beside it for keys an agent should not hold (fa-unfy); it
    /// grants nothing and is never read again for authority.
    token_file: Option<PathBuf>,
    pub(crate) member_access: Option<std::sync::Arc<MemberAccess>>,
}

impl LaunchAuthority {
    /// With no explicit grants the template holds read/post/verify. A
    /// nonempty grant list is the complete requested op set, bounded by the
    /// template ceiling; it never silently adds omitted operations.
    pub fn new(
        book: PathBuf,
        keys: Option<PathBuf>,
        principal: impl Into<String>,
        profile: LaunchProfile,
        grants: &[&str],
    ) -> Result<Self, String> {
        let principal = principal.into();
        if principal.is_empty() || principal.trim() != principal || principal.len() > 256 {
            return Err(
                "the launch principal must be 1..=256 bytes without surrounding whitespace".into(),
            );
        }
        let ops = if grants.is_empty() {
            vec![Op::Read, Op::Post, Op::Verify]
        } else {
            grants
                .iter()
                .map(|name| {
                    Op::from_name(name)
                        .ok_or_else(|| format!("unknown launch capability op `{name}`"))
                })
                .collect::<Result<Vec<_>, _>>()?
        };
        for op in &ops {
            if !profile.ceiling().contains(op) {
                return Err(format!(
                    "launch profile `{}` cannot hold `{op}`; grants must stay within its operation ceiling",
                    profile.name()
                ));
            }
        }
        let holder = principal_vid(&principal);
        let capability = Capability::new(holder, profile.kernel_profile(), &ops, holder)
            .map_err(|e| format!("launch capability: {e}"))?;
        Ok(Self {
            book: launch_path(book, "book")?,
            keys: keys.map(|path| launch_path(path, "keys")).transpose()?,
            files: None,
            files_withheld: None,
            files_named: false,
            principal,
            profile,
            posture: SessionPosture::Mcp,
            capability,
            issued: None,
            token: None,
            token_file: None,
            member_access: None,
        })
    }

    /// An MCP session bound to a holder's issued token (plan §14.2, fa-v62):
    /// the token's principal, its journaled capability verbatim (so its
    /// ceilings, scope caveats and expiry hold), and the profile it was issued
    /// under. The token's secret has already proven possession
    /// ([`fa_policy::CapabilityToken`] refuses a mismatched one), and the
    /// kernel admits the capability only against its journaled issuance
    /// (FA-REF-156), so an altered or never-issued token reaches nothing.
    pub fn from_token(
        book: PathBuf,
        keys: Option<PathBuf>,
        token: &CapabilityToken,
    ) -> Result<Self, String> {
        let capability = token.capability().clone();
        let profile = match capability.profile() {
            Profile::Agent => LaunchProfile::Agent,
            Profile::Human => LaunchProfile::Preparer,
            Profile::System => {
                return Err("a System-profile capability never binds an MCP session".into());
            }
        };
        // An MCP session never holds more than a launch template's ceiling,
        // however the token was issued: approval, close and issuance stay
        // with the operator.
        if let Some(op) = capability
            .ops()
            .iter()
            .find(|op| !profile.ceiling().contains(op))
        {
            return Err(format!(
                "the token grants `{op}`, beyond the {} session ceiling; issue the MCP holder a token within it",
                profile.name()
            ));
        }
        let issued = capability
            .commitment()
            .map_err(|e| format!("token capability: {e}"))?;
        Ok(Self {
            book: launch_path(book, "book")?,
            keys: keys.map(|path| launch_path(path, "keys")).transpose()?,
            files: None,
            files_withheld: None,
            files_named: false,
            principal: token.principal().to_string(),
            profile,
            posture: SessionPosture::Mcp,
            capability,
            issued: Some(issued),
            token: Some(token.clone()),
            token_file: None,
            member_access: None,
        })
    }

    /// Bind an ordinary CLI or daemon request to its holder's exact token.
    /// A Human operator whose exact operations exceed both MCP launch
    /// ceilings may confirm commands. A token relayed by MCP can therefore
    /// never acquire confirmation authority at the daemon. The capability
    /// still decides which registered operations the holder may perform.
    ///
    /// Tokens within the MCP ceiling retain the existing restricted posture,
    /// even when their base profile and operator kind are Human: the daemon
    /// receives the same token bytes from both transports. No capability is
    /// widened or reissued, and current issuance, revocation, expiry and scope
    /// admission still precede protected reads or writes.
    pub fn from_operator_token(
        book: PathBuf,
        keys: Option<PathBuf>,
        token: &CapabilityToken,
    ) -> Result<Self, String> {
        let capability = token.capability();
        let operator = capability.profile() == Profile::Human
            && capability.operator_kind() == fa_policy::OperatorKind::Human
            && [LaunchProfile::Agent, LaunchProfile::Preparer]
                .into_iter()
                .all(|profile| {
                    capability
                        .ops()
                        .iter()
                        .any(|op| !profile.ceiling().contains(op))
                });
        if !operator {
            return Self::from_token(book, keys, token);
        }
        let issued = capability
            .commitment()
            .map_err(|e| format!("token capability: {e}"))?;
        Ok(Self {
            book: launch_path(book, "book")?,
            keys: keys.map(|path| launch_path(path, "keys")).transpose()?,
            files: None,
            files_withheld: None,
            files_named: false,
            principal: token.principal().to_string(),
            profile: LaunchProfile::Preparer,
            posture: SessionPosture::HumanOperator,
            capability: capability.clone(),
            issued: Some(issued),
            token: Some(token.clone()),
            token_file: None,
            member_access: None,
        })
    }

    /// Whether this exact token belongs to the ordinary Human-operator route.
    /// Confirmation changes no rights, and never releases identity or path
    /// binding. MCP sessions always return false.
    #[must_use]
    pub fn can_confirm(&self) -> bool {
        self.posture == SessionPosture::HumanOperator
    }

    /// The issued capability's commitment when bound to a token.
    #[must_use]
    pub fn issued(&self) -> Option<[u8; 32]> {
        self.issued
    }

    /// The token this session is bound to, if any.
    #[must_use]
    pub fn token(&self) -> Option<&CapabilityToken> {
        self.token.as_ref()
    }

    /// Record the file the session's token was read from (data only).
    #[must_use]
    pub fn with_token_file(mut self, path: PathBuf) -> Self {
        self.token_file = Some(path);
        self
    }

    /// The file `fa --token` read this session's token from, if any. A
    /// command fad answers never has one: the caller's files stay with the
    /// caller.
    #[must_use]
    pub fn token_file(&self) -> Option<&Path> {
        self.token_file.as_deref()
    }

    /// Mark a launch-bound session as an MCP AI operator (plan §14.4, bead
    /// fa-5npo): an MCP `Preparer` retains its `Human` base profile (so it can
    /// hold `post_softclosed`) while setting `operator_kind = Agent` so SoD
    /// (`agent_prepared_human_approvers`) and document upload grading
    /// (`AgentUpload`) record an AI operator, never a human.
    pub fn as_mcp_operator(mut self) -> Result<Self, String> {
        if self.can_confirm() {
            return Err("a Human operator token cannot bind an MCP session".into());
        }
        self.capability = self
            .capability
            .with_operator_kind(fa_policy::OperatorKind::Agent)
            .map_err(|e| format!("MCP operator capability: {e}"))?;
        Ok(self)
    }

    /// Attach an optional launch filesystem root (`--files <dir>`). When set,
    /// the directory must exist at launch and is canonicalized once; caller
    /// path arguments are confined to this directory with no `..`, symlinks,
    /// or absolute escapes.
    pub fn with_files(mut self, files: Option<PathBuf>) -> Result<Self, String> {
        self.files = match files {
            None => None,
            Some(path) => {
                let root = launch_files_root(path)?;
                if let Some(book) = self.book_holding_root(&root) {
                    return Err(format!(
                        "launch files root `{}` is inside the book directory `{}`",
                        root.display(),
                        book.display()
                    ));
                }
                Some(root)
            }
        };
        self.files_named = self.files.is_some();
        Ok(self)
    }

    /// Attach the working directory as the files root of an `fa --token`
    /// session (fa-yha's containment rule). The holder did not choose it, so
    /// it refuses nothing at launch. One inside a book directory, or one that
    /// cannot be a root (not UTF-8, or gone), leaves the session without a
    /// files root: a command that names no host file still runs, and one
    /// that names a host file is refused, saying why (fa-1ws6). It is never a
    /// named root: through a fad, the session's paths still resolve in the
    /// daemon's own `--files-root`, as they always have (fa-smz9).
    #[must_use]
    pub fn with_working_directory(mut self, cwd: Option<PathBuf>) -> Self {
        let Some(path) = cwd else {
            return self;
        };
        self.files = None;
        self.files_named = false;
        self.files_withheld = match launch_files_root(path) {
            Err(reason) => Some(format!(
                "the working directory cannot be a files root ({reason}), so this session reaches no host file; run fa from an existing directory whose path is UTF-8"
            )),
            Ok(root) => match self.book_holding_root(&root) {
                Some(book) => Some(format!(
                    "the working directory `{}` lies inside the book directory `{}`, so this session reaches no host file; run fa from a directory outside every book",
                    root.display(),
                    book.display()
                )),
                None => {
                    self.files = Some(root);
                    None
                }
            },
        };
        self
    }

    /// The book directory a launch files root lies in: the served book under
    /// any spelling, or any other book (fa-1ws6). Every path under such a
    /// root would be refused.
    fn book_holding_root(&self, root: &Path) -> Option<PathBuf> {
        let identities = self.protected_identities();
        if self.protected().iter().any(|book| root.starts_with(book))
            || root.ancestors().any(|dir| names_one_of(dir, &identities))
        {
            return Some(self.book.clone());
        }
        enclosing_book_dir(root, None).map(Path::to_path_buf)
    }

    /// The `--files` root named at launch, which a request forwarded to the
    /// book's fad carries so that fad resolves its paths there (fa-smz9).
    /// `None` for a session without one, or rooted at its working directory.
    #[must_use]
    pub fn named_files(&self) -> Option<&Path> {
        self.files.as_deref().filter(|_| self.files_named)
    }

    /// The book directory and an explicit key file, as given and
    /// canonicalized. The `--files` root may contain the book (the registry's
    /// own layout), but no caller path may name these: they are the book's
    /// storage and signing key, never host documents.
    fn protected(&self) -> Vec<PathBuf> {
        let mut paths = Vec::new();
        for path in std::iter::once(&self.book).chain(self.keys.as_ref()) {
            if let Ok(canonical) = std::fs::canonicalize(path) {
                paths.push(canonical);
            }
            paths.push(path.clone());
        }
        paths
    }

    /// The identity of each protected object that exists: the book
    /// directory, its default key file and an explicit key file.
    fn protected_identities(&self) -> Vec<(u64, u64)> {
        let default_keys = self.book.join("book.keys");
        std::iter::once(&self.book)
            .chain(self.keys.as_ref())
            .chain(std::iter::once(&default_keys))
            .filter_map(|path| std::fs::metadata(path).ok().as_ref().and_then(identity))
            .collect()
    }

    #[must_use]
    pub fn book(&self) -> &Path {
        &self.book
    }

    #[must_use]
    pub fn keys(&self) -> Option<&Path> {
        self.keys.as_deref()
    }

    #[must_use]
    pub fn files(&self) -> Option<&Path> {
        self.files.as_deref()
    }

    /// Why this session has no files root although it was given a working
    /// directory (`with_working_directory`).
    #[must_use]
    pub fn files_withheld(&self) -> Option<&str> {
        self.files_withheld.as_deref()
    }

    /// Resolve a caller-supplied relative path under the launch `--files`
    /// root, rejecting absolute paths, `..` traversal, option-shaped strings,
    /// and any symlink component along the path.
    pub fn resolve_in_files_root(
        &self,
        raw: &str,
        allow_missing_leaf: bool,
    ) -> Result<PathBuf, String> {
        let Some(root) = self.files.as_deref() else {
            return Err(self.files_withheld.clone().unwrap_or_else(|| {
                "no --files launch root is configured; supply inline content instead".into()
            }));
        };
        if raw.is_empty() || raw == "-" || raw.starts_with('-') {
            return Err(format!(
                "path `{raw}` must be a non-empty relative path inside the --files launch root"
            ));
        }
        let rel = Path::new(raw);
        if rel.is_absolute() {
            return Err(format!(
                "absolute path `{raw}` is forbidden; paths must be relative to the --files launch root"
            ));
        }
        let mut normal_segments = Vec::new();
        for component in rel.components() {
            match component {
                Component::Normal(seg) => {
                    if seg.is_empty() {
                        return Err(format!("invalid empty path segment in `{raw}`"));
                    }
                    normal_segments.push(seg);
                }
                Component::ParentDir => {
                    return Err(format!(
                        "parent traversal `..` in `{raw}` is forbidden under --files"
                    ));
                }
                Component::RootDir | Component::Prefix(_) => {
                    return Err(format!(
                        "absolute path `{raw}` is forbidden; paths must be relative to the --files launch root"
                    ));
                }
                Component::CurDir => {}
            }
        }
        if normal_segments.is_empty() {
            return Err(format!(
                "`{raw}` does not name a file inside the --files launch root"
            ));
        }
        let protected = self.protected();
        let identities = self.protected_identities();
        let named = || {
            format!(
                "path `{raw}` names the book directory or its key file, which are never host files"
            )
        };
        let mut cur = root.to_path_buf();
        let total = normal_segments.len();
        for (idx, seg) in normal_segments.into_iter().enumerate() {
            let is_last = idx + 1 == total;
            cur.push(seg);
            if protected.iter().any(|path| cur.starts_with(path)) {
                return Err(named());
            }
            match std::fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(format!(
                            "symlink component in `{raw}` is forbidden under --files"
                        ));
                    }
                    if identity(&meta).is_some_and(|id| identities.contains(&id)) {
                        return Err(named());
                    }
                    if !is_last && !meta.is_dir() {
                        return Err(format!(
                            "intermediate component in `{raw}` is not a directory under --files"
                        ));
                    }
                    if is_last && meta.is_dir() {
                        return Err(format!(
                            "`{raw}` names a directory, not a file, under --files"
                        ));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    if is_last && allow_missing_leaf {
                        break;
                    }
                    return Err(format!(
                        "`{raw}` does not exist under the --files launch root: {e}"
                    ));
                }
                Err(e) => {
                    return Err(format!(
                        "cannot inspect `{raw}` under the --files launch root: {e}"
                    ));
                }
            }
        }
        if !cur.starts_with(root) || cur == root || cur.to_str().is_none() {
            return Err(format!("`{raw}` escapes the --files launch root"));
        }
        refuse_book_material(&cur, root, raw)?;
        Ok(cur)
    }

    #[must_use]
    pub fn principal(&self) -> &str {
        &self.principal
    }

    #[must_use]
    pub fn principal_vid(&self) -> VId {
        self.capability.holder()
    }

    #[must_use]
    pub fn profile(&self) -> LaunchProfile {
        self.profile
    }

    /// The actual advertised profile: an operator token retains Human, while
    /// MCP sessions name their bounded Agent or Preparer launch template.
    #[must_use]
    pub fn profile_name(&self) -> &'static str {
        if self.can_confirm() {
            self.capability.profile().name()
        } else {
            self.profile.name()
        }
    }

    #[must_use]
    pub fn capability(&self) -> &Capability {
        &self.capability
    }

    #[must_use]
    pub fn envelope_json(&self) -> Json {
        obj(vec![
            (
                "posture",
                s(if self.issued.is_some() {
                    "issued-token"
                } else {
                    "mcp-launch-config"
                }),
            ),
            ("principal", s(&self.principal)),
            ("profile", s(self.profile_name())),
            (
                "ops",
                Json::Arr(
                    self.capability
                        .ops()
                        .iter()
                        .map(|op| s(op.name()))
                        .collect(),
                ),
            ),
        ])
    }
}

fn launch_path(path: PathBuf, field: &str) -> Result<PathBuf, String> {
    if path.as_os_str().is_empty() {
        return Err(format!("a launch {field} path is required"));
    }
    let path = if path.is_absolute() {
        path
    } else {
        std::env::current_dir()
            .map_err(|e| format!("launch working directory: {e}"))?
            .join(path)
    };
    if path.to_str().is_none() {
        return Err(format!("the launch {field} path must be UTF-8"));
    }
    Ok(path)
}

/// Validate and canonicalize a daemon or launch `--files-root` / `--files`
/// containment directory (`fa-udti`, `fa-yha`). The path must exist, must not
/// be a symlink, and must be a directory.
pub fn validate_files_root(path: PathBuf) -> Result<PathBuf, String> {
    launch_files_root(path)
}

/// Resolve a caller-supplied path against the daemon's `--files-root` (`root`),
/// rejecting `..` traversal, symlinks, paths inside `book_dir`, and absolute
/// paths outside `root` (`fa-udti`).
pub fn resolve_in_daemon_files_root(
    root: &Path,
    book_dir: &Path,
    raw: &str,
    allow_missing_leaf: bool,
) -> Result<PathBuf, String> {
    if raw.is_empty() || raw == "-" || raw.starts_with('-') {
        return Err(format!(
            "path `{raw}` must name a file inside --files-root `{}`",
            root.display()
        ));
    }
    let candidate = Path::new(raw);
    for component in candidate.components() {
        if matches!(component, Component::ParentDir) {
            return Err(format!(
                "parent traversal `..` in `{raw}` is forbidden under --files-root `{}`",
                root.display()
            ));
        }
    }
    let rel = if candidate.is_relative() {
        candidate
    } else if let Ok(stripped) = candidate.strip_prefix(root) {
        stripped
    } else {
        return Err(format!(
            "absolute path `{raw}` is outside --files-root `{}`",
            root.display()
        ));
    };
    let mut normal_segments = Vec::new();
    for component in rel.components() {
        match component {
            Component::Normal(seg) => {
                if seg.is_empty() {
                    return Err(format!("invalid empty path segment in `{raw}`"));
                }
                normal_segments.push(seg);
            }
            Component::ParentDir => {
                return Err(format!(
                    "parent traversal `..` in `{raw}` is forbidden under --files-root `{}`",
                    root.display()
                ));
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "absolute path `{raw}` is outside --files-root `{}`",
                    root.display()
                ));
            }
            Component::CurDir => {}
        }
    }
    if normal_segments.is_empty() {
        return Err(format!(
            "`{raw}` does not name a file inside --files-root `{}`",
            root.display()
        ));
    }
    let canon_book = std::fs::canonicalize(book_dir).unwrap_or_else(|_| book_dir.to_path_buf());
    let default_keys = book_dir.join("book.keys");
    let identities: Vec<_> = [book_dir, default_keys.as_path()]
        .into_iter()
        .filter_map(|path| std::fs::metadata(path).ok().as_ref().and_then(identity))
        .collect();
    let mut cur = root.to_path_buf();
    let total = normal_segments.len();
    for (idx, seg) in normal_segments.into_iter().enumerate() {
        let is_last = idx + 1 == total;
        cur.push(seg);
        if cur == canon_book
            || cur.starts_with(&canon_book)
            || cur == book_dir
            || cur.starts_with(book_dir)
        {
            return Err(format!(
                "path `{raw}` resolves inside book directory `{}` and cannot be accessed as a host file",
                book_dir.display()
            ));
        }
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "symlink component in `{raw}` is forbidden under --files-root `{}`",
                        root.display()
                    ));
                }
                if identity(&meta).is_some_and(|id| identities.contains(&id)) {
                    return Err(format!(
                        "path `{raw}` resolves inside book directory `{}` and cannot be accessed as a host file",
                        book_dir.display()
                    ));
                }
                if !is_last && !meta.is_dir() {
                    return Err(format!(
                        "intermediate component in `{raw}` is not a directory under --files-root `{}`",
                        root.display()
                    ));
                }
                if is_last && meta.is_dir() {
                    return Err(format!(
                        "`{raw}` names a directory, not a file, under --files-root `{}`",
                        root.display()
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if is_last && allow_missing_leaf {
                    break;
                }
                return Err(format!(
                    "`{raw}` does not exist under --files-root `{}`: {e}",
                    root.display()
                ));
            }
            Err(e) => {
                return Err(format!(
                    "cannot inspect `{raw}` under --files-root `{}`: {e}",
                    root.display()
                ));
            }
        }
    }
    let resolved = if allow_missing_leaf && !cur.exists() {
        let parent = cur
            .parent()
            .ok_or_else(|| format!("`{raw}` has no parent under --files-root"))?;
        let canon_parent = std::fs::canonicalize(parent)
            .map_err(|e| format!("cannot canonicalize parent of `{raw}`: {e}"))?;
        if !canon_parent.starts_with(root)
            || canon_parent == canon_book
            || canon_parent.starts_with(&canon_book)
        {
            return Err(format!("`{raw}` escapes --files-root `{}`", root.display()));
        }
        canon_parent.join(
            cur.file_name()
                .ok_or_else(|| format!("`{raw}` has no file name"))?,
        )
    } else {
        let canon =
            std::fs::canonicalize(&cur).map_err(|e| format!("cannot canonicalize `{raw}`: {e}"))?;
        if !canon.starts_with(root)
            || canon == root
            || canon == canon_book
            || canon.starts_with(&canon_book)
        {
            return Err(format!("`{raw}` escapes --files-root `{}`", root.display()));
        }
        canon
    };
    if resolved.to_str().is_none() {
        return Err(format!("`{raw}` is not valid UTF-8 under --files-root"));
    }
    refuse_book_material(&resolved, root, raw)?;
    Ok(resolved)
}

/// A filesystem object's identity. Another spelling of a protected path, in
/// another case or Unicode normalization on a folding volume, or a hard link
/// to a key file, names the same object without sharing its bytes, and
/// canonicalization can keep the spelling it was given.
#[cfg(unix)]
fn identity(meta: &std::fs::Metadata) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    Some((meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
fn identity(_: &std::fs::Metadata) -> Option<(u64, u64)> {
    None
}

/// Whether `path` exists and is one of the objects in `identities`.
fn names_one_of(path: &Path, identities: &[(u64, u64)]) -> bool {
    std::fs::metadata(path)
        .ok()
        .as_ref()
        .and_then(identity)
        .is_some_and(|id| identities.contains(&id))
}

/// Whether `path` is `dir` or lies inside it under any spelling: by its
/// bytes, as given or canonicalized, or because `path` or one of its
/// ancestors is `dir` by identity (another case or normalization on a
/// folding volume). Off unix only the bytes are compared. fad uses it at
/// launch to keep the book directory and an explicit key file out of its
/// `--files-root` (fa-91on).
#[must_use]
pub fn lies_within(path: &Path, dir: &Path) -> bool {
    let canonical_dir = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if path.starts_with(dir) || canonical.starts_with(&canonical_dir) {
        return true;
    }
    let identities: Vec<_> = std::fs::metadata(dir)
        .ok()
        .as_ref()
        .and_then(identity)
        .into_iter()
        .collect();
    canonical
        .ancestors()
        .any(|ancestor| names_one_of(ancestor, &identities))
}

/// The root file a FrankenGraphDB database directory holds from its first
/// open on (fgdb-chronicle's `store::ROOT_FILE_NAME`): every open creates it
/// when it is missing.
const STORE_ROOT_FILE: &str = "manifest.root";

/// Whether `dir` is a book directory: a real directory whose `store` is a
/// real directory that holds the store's root file. `Lease::is_book_dir`
/// asks only for `store`, which an ordinary folder holding a `Store` folder
/// satisfies on a case-folding volume. This reads through std, because the
/// lease's reader builds a runtime for every call.
fn is_book_directory(dir: &Path) -> bool {
    let real_dir = |path: &Path| std::fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir());
    let store = dir.join("store");
    real_dir(dir)
        && real_dir(&store)
        && std::fs::symlink_metadata(store.join(STORE_ROOT_FILE)).is_ok_and(|meta| meta.is_file())
}

/// The innermost book directory that holds `path`, `path` itself included.
/// With `within`, only `within` and the directories under it are asked: a
/// resolved caller path lies under its files root, and launch has refused a
/// root inside a book. No caller path reaches any book's storage or default
/// key file, not only the served book's (fa-1ws6).
fn enclosing_book_dir<'a>(path: &'a Path, within: Option<&Path>) -> Option<&'a Path> {
    path.ancestors()
        .take_while(|dir| within.is_none_or(|root| dir.starts_with(root)))
        .find(|dir| is_book_directory(dir))
}

/// The innermost book directory that holds `path` or one of its ancestors,
/// `path` itself included. fad refuses a `--files-root` inside any book
/// (fa-1ws6), as `--files` launch roots are.
#[must_use]
pub fn book_directory_holding(path: &Path) -> Option<PathBuf> {
    enclosing_book_dir(path, None).map(Path::to_path_buf)
}

/// The most the key-file check reads. A key file is under 300 bytes; the
/// loaders skip blank lines, so this leaves room for padding.
const MAX_KEY_FILE_BYTES: u64 = 64 * 1024;

/// Which key file the existing file `path` is, if it is one:
/// - a book key file (`fa::BookKeys::load`): three lines of 64 hex
///   characters and nothing else;
/// - a principal or witness signing key (`fa principal key new`,
///   `fa checkpoint witness-key`): one such line, in a file only its owner
///   may read, as the loader requires. Group- or world-readable, it is taken
///   for a digest.
///
/// Whatever it is named and wherever it lies, a key file is a secret, never
/// host content (fa-1ws6). The file is opened without following a symlink
/// and without blocking, then judged by the open handle, so a swap after
/// resolution cannot make the check follow a link or wait on a pipe. At most
/// `MAX_KEY_FILE_BYTES + 1` bytes are read.
fn key_file_kind(path: &Path) -> Option<&'static str> {
    use std::io::Read;
    if !std::fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file()) {
        return None;
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    crate::lease::apply_no_follow(&mut options);
    let file = options.open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_KEY_FILE_BYTES {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(MAX_KEY_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    let text = std::str::from_utf8(&bytes).ok()?;
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    if !lines
        .iter()
        .all(|line| line.len() == 64 && line.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return None;
    }
    match lines.len() {
        3 => Some("a book key file (three lines of 64 hex characters)"),
        1 if owner_only(&meta) => {
            Some("a signing key file (one line of 64 hex characters that only its owner may read)")
        }
        _ => None,
    }
}

/// Whether only the file's owner may read or write it, as the key loaders
/// require. Off unix there is no mode to ask, so every such file counts.
#[cfg(unix)]
fn owner_only(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o077 == 0
}

#[cfg(not(unix))]
fn owner_only(_: &std::fs::Metadata) -> bool {
    true
}

/// Refuse a resolved caller path, under the files root `root`, that lies
/// inside any book directory or whose existing file is a key file (fa-1ws6).
/// `shown` names the path as the caller spelled it.
fn refuse_book_material(resolved: &Path, root: &Path, shown: &str) -> Result<(), String> {
    if let Some(book) = enclosing_book_dir(resolved, Some(root)) {
        return Err(format!(
            "path `{shown}` lies inside the book directory `{}`; no book's storage or key file is a host file",
            book.file_name().map_or_else(
                || book.display().to_string(),
                |name| name.to_string_lossy().into_owned()
            )
        ));
    }
    if let Some(kind) = key_file_kind(resolved) {
        return Err(format!(
            "`{shown}` is {kind}; a key file is never host content, so keep key files outside the files root"
        ));
    }
    Ok(())
}

fn launch_files_root(path: PathBuf) -> Result<PathBuf, String> {
    let path = launch_path(path, "files")?;
    let meta = std::fs::symlink_metadata(&path)
        .map_err(|e| format!("launch files root `{}`: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "launch files root `{}` cannot be a symlink",
            path.display()
        ));
    }
    if !meta.is_dir() {
        return Err(format!(
            "launch files root `{}` must be a directory",
            path.display()
        ));
    }
    let canonical = std::fs::canonicalize(&path)
        .map_err(|e| format!("launch files root `{}`: {e}", path.display()))?;
    if canonical.to_str().is_none() {
        return Err("the launch files root path must be UTF-8".into());
    }
    Ok(canonical)
}

/// No fixed op ceiling exists on the ordinary embedded-owner route. Null
/// ops means per-command self-issuance, not an authenticated empty grant.
pub(crate) fn owner_envelope(principal: Option<&str>) -> Json {
    obj(vec![
        ("posture", s("embedded-owner")),
        ("principal", principal.map_or(Json::Null, s)),
        ("profile", s(Profile::Human.name())),
        ("ops", Json::Null),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn launch(profile: LaunchProfile, grants: &[&str]) -> Result<LaunchAuthority, String> {
        LaunchAuthority::new(PathBuf::from("/book"), None, "agent-7", profile, grants)
    }

    #[test]
    fn the_default_template_reaches_the_kernel_as_an_agent() {
        let authority = launch(LaunchProfile::default(), &[]).unwrap();
        assert_eq!(authority.capability().profile(), Profile::Agent);
        assert_eq!(authority.capability().holder(), principal_vid("agent-7"));
        assert_eq!(
            authority
                .capability()
                .ops()
                .iter()
                .copied()
                .collect::<Vec<_>>(),
            vec![Op::Read, Op::Post, Op::Verify]
        );
        assert_eq!(
            authority
                .envelope_json()
                .get("profile")
                .and_then(Json::as_str),
            Some("agent")
        );
    }

    #[test]
    fn explicit_grants_are_bounded_and_do_not_add_implicit_authority() {
        for profile in [LaunchProfile::Agent, LaunchProfile::Preparer] {
            for op in Op::ALL {
                let result = launch(profile, &[op.name()]);
                assert_eq!(
                    result.is_ok(),
                    profile.ceiling().contains(&op),
                    "{profile:?} {op}"
                );
            }
        }
        let reader = launch(LaunchProfile::Agent, &["read"]).unwrap();
        assert!(!reader.capability().holds(Op::Post));
        assert!(!reader.capability().holds(Op::Verify));
        assert!(
            launch(LaunchProfile::Agent, &["approve"])
                .unwrap_err()
                .contains("cannot hold")
        );
        assert!(launch(LaunchProfile::Agent, &["post_closed"]).is_err());
        assert!(launch(LaunchProfile::Agent, &["migrate"]).is_err());
        assert!(launch(LaunchProfile::Agent, &["witness"]).is_err());
        assert!(launch(LaunchProfile::Preparer, &["approve"]).is_err());
        assert_eq!(LaunchProfile::from_name("human"), None);
        assert_eq!(LaunchProfile::from_name("system"), None);
    }

    #[test]
    fn launch_ceilings_match_registered_templates_and_maintenance_is_explicit() {
        use std::collections::BTreeSet;

        for (launch_profile, template) in [
            (LaunchProfile::Agent, fa_policy::ProfileTemplate::Agent),
            (
                LaunchProfile::Preparer,
                fa_policy::ProfileTemplate::Preparer,
            ),
        ] {
            assert_eq!(
                launch_profile
                    .ceiling()
                    .iter()
                    .copied()
                    .collect::<BTreeSet<_>>(),
                template
                    .ops_ceiling()
                    .iter()
                    .copied()
                    .collect::<BTreeSet<_>>(),
            );
            assert!(
                !launch(launch_profile, &[])
                    .unwrap()
                    .capability()
                    .holds(Op::Maintain)
            );
        }
        assert!(launch(LaunchProfile::Agent, &["maintain"]).is_err());
        let maintainer = launch(LaunchProfile::Preparer, &["read", "verify", "maintain"]).unwrap();
        assert_eq!(maintainer.capability().profile(), Profile::Human);
        assert_eq!(
            maintainer.capability().ops(),
            &BTreeSet::from([Op::Read, Op::Verify, Op::Maintain]),
        );
        // Maintenance is derived-state work, not an attributable human
        // judgment. A trusted Preparer can retain its explicit grant over
        // MCP without relabeling the AI operator as human.
        let mcp = maintainer.as_mcp_operator().unwrap();
        assert_eq!(mcp.capability().profile(), Profile::Human);
        assert_eq!(
            mcp.capability().operator_kind(),
            fa_policy::OperatorKind::Agent
        );
        assert_eq!(mcp.capability().sod_profile(), Profile::Agent);
        assert!(mcp.capability().holds(Op::Maintain));
        assert_eq!(
            Capability::decode(&mcp.capability().canonical_bytes().unwrap()).unwrap(),
            *mcp.capability(),
        );
        assert!(
            mcp.capability()
                .clone()
                .with_operator_kind(fa_policy::OperatorKind::Human)
                .is_err()
        );
    }

    /// fa-v62: a token binds the session to its own journaled capability
    /// (possession caveat included), and never beyond a launch ceiling.
    #[test]
    fn an_issued_token_binds_its_capability_within_the_launch_ceiling() {
        let secret = [9; 32];
        let token = |profile: Profile, ops: &[Op]| {
            let cap = Capability::new(principal_vid("agent-7"), profile, ops, VId(1))
                .unwrap()
                .holder_bound(fa_policy::possession_digest(&secret));
            CapabilityToken::new("agent-7", cap, secret).unwrap()
        };
        let agent = token(Profile::Agent, &[Op::Read, Op::Post]);
        let bound = LaunchAuthority::from_token(PathBuf::from("/book"), None, &agent).unwrap();
        assert_eq!(bound.capability(), agent.capability());
        assert_eq!(bound.principal_vid(), principal_vid("agent-7"));
        assert_eq!(
            bound.issued(),
            Some(agent.capability().commitment().unwrap())
        );
        let envelope = bound.envelope_json();
        assert_eq!(
            envelope.get("posture").and_then(Json::as_str),
            Some("issued-token")
        );
        assert_eq!(
            envelope.get("profile").and_then(Json::as_str),
            Some("agent")
        );
        let preparer = token(Profile::Human, &[Op::Read, Op::PostSoftclosed]);
        let bound = LaunchAuthority::from_token(PathBuf::from("/book"), None, &preparer).unwrap();
        assert_eq!(
            bound.envelope_json().get("profile").and_then(Json::as_str),
            Some("preparer")
        );
        let approver = token(Profile::Human, &[Op::Read, Op::Approve]);
        let refused = LaunchAuthority::from_token(PathBuf::from("/book"), None, &approver);
        assert!(refused.unwrap_err().contains("`approve`"));
        let system = token(Profile::System, &[Op::Read]);
        assert!(LaunchAuthority::from_token(PathBuf::from("/book"), None, &system).is_err());
    }

    #[test]
    fn human_operator_tokens_preserve_caveats_and_cannot_bind_mcp() {
        let secret = [0x31; 32];
        for op in [
            Op::PostClosed,
            Op::Approve,
            Op::Close,
            Op::Reopen,
            Op::Restate,
            Op::Migrate,
            Op::SchemaChange,
            Op::RuleChange,
            Op::IssueCapability,
            Op::Witness,
            Op::Hold,
            Op::Erase,
            Op::Privileged,
            Op::Receivership,
        ] {
            // The daemon sees only token bytes, so these sets must remain
            // disjoint even if an MCP launch ceiling changes in the future.
            for profile in [LaunchProfile::Agent, LaunchProfile::Preparer] {
                assert!(!profile.ceiling().contains(&op), "{profile:?}: {op}");
            }
            let capability = Capability::new(
                principal_vid("controller"),
                Profile::Human,
                &[Op::Read, op],
                VId(1),
            )
            .unwrap()
            .for_books(&[fa_model::Id128([7; 16])])
            .unwrap()
            .for_periods(&["FY2026-P03"])
            .unwrap()
            .expiring_at(fgdb_types::CommitSeq(41))
            .holder_bound(fa_policy::possession_digest(&secret));
            let token = CapabilityToken::new("controller", capability.clone(), secret).unwrap();
            assert!(LaunchAuthority::from_token(PathBuf::from("/book"), None, &token).is_err());
            let authority =
                LaunchAuthority::from_operator_token(PathBuf::from("/book"), None, &token).unwrap();
            assert!(authority.can_confirm());
            assert_eq!(authority.capability(), &capability);
            assert_eq!(authority.issued(), Some(capability.commitment().unwrap()));
            assert_eq!(
                authority.token().unwrap().canonical_bytes().unwrap(),
                token.canonical_bytes().unwrap()
            );
            assert_eq!(authority.principal(), "controller");
            assert_eq!(authority.principal_vid(), capability.holder());
            assert_eq!(authority.book(), Path::new("/book"));
            assert_eq!(
                authority
                    .envelope_json()
                    .get("profile")
                    .and_then(Json::as_str),
                Some("Human")
            );
            assert!(authority.as_mcp_operator().is_err());
        }
    }

    #[test]
    fn ordinary_tokens_without_separating_human_authority_keep_mcp_restrictions() {
        let secret = [0x32; 32];
        let token = |capability: Capability| {
            CapabilityToken::new(
                "holder",
                capability.holder_bound(fa_policy::possession_digest(&secret)),
                secret,
            )
            .unwrap()
        };
        for profile in [Profile::Agent, Profile::Human] {
            let token = token(
                Capability::new(
                    principal_vid("holder"),
                    profile,
                    &[Op::Read, Op::Post],
                    VId(1),
                )
                .unwrap(),
            );
            let strict = LaunchAuthority::from_token(PathBuf::from("/book"), None, &token).unwrap();
            let ordinary =
                LaunchAuthority::from_operator_token(PathBuf::from("/book"), None, &token).unwrap();
            assert!(!ordinary.can_confirm());
            assert_eq!(ordinary.capability(), strict.capability());
            assert_eq!(ordinary.envelope_json(), strict.envelope_json());
        }
        // Even the full Human Preparer ceiling can be relayed by MCP and
        // must never acquire operator confirmation at the daemon.
        let preparer = token(
            Capability::new(
                principal_vid("holder"),
                Profile::Human,
                &[
                    Op::Read,
                    Op::Post,
                    Op::PostSoftclosed,
                    Op::Verify,
                    Op::Reconcile,
                    Op::Produce,
                    Op::PartialView,
                    Op::Maintain,
                ],
                VId(1),
            )
            .unwrap(),
        );
        let strict = LaunchAuthority::from_token(PathBuf::from("/book"), None, &preparer).unwrap();
        let ordinary =
            LaunchAuthority::from_operator_token(PathBuf::from("/book"), None, &preparer).unwrap();
        assert!(!ordinary.can_confirm());
        assert_eq!(ordinary.capability(), strict.capability());
        assert_eq!(ordinary.envelope_json(), strict.envelope_json());

        // The Agent base profile rejects these operations structurally.
        // Broader base profiles with Agent provenance still obey MCP's ceiling.
        for op in [Op::Witness, Op::PostClosed, Op::Migrate, Op::Hold] {
            assert!(
                Capability::new(principal_vid("holder"), Profile::Agent, &[op], VId(1)).is_err(),
                "{op} exceeds the Agent profile ceiling"
            );
            for profile in [Profile::Human, Profile::System] {
                let capability = Capability::new(principal_vid("holder"), profile, &[op], VId(1))
                    .unwrap()
                    .with_operator_kind(fa_policy::OperatorKind::Agent)
                    .unwrap();
                assert!(
                    LaunchAuthority::from_operator_token(
                        PathBuf::from("/book"),
                        None,
                        &token(capability),
                    )
                    .is_err(),
                    "{profile:?}: {op}"
                );
            }
        }
    }

    /// A fresh directory name for one test under `parent`.
    fn fresh_under(parent: &Path, label: &str) -> PathBuf {
        parent.join(format!(
            "fa-authority-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ))
    }

    /// Where a test that needs a case-folding volume runs a second time
    /// when the temporary directory does not fold case. rch points TMPDIR at
    /// a case-sensitive build volume, so on mac-mini-max the case branches
    /// below never ran (fa-91on, 2026-12-25). macOS's boot volume folds case
    /// unless it was formatted otherwise, and /private/tmp is on it.
    const FOLDING_FALLBACK: Option<&str> = if cfg!(target_os = "macos") {
        Some("/private/tmp")
    } else {
        None
    };

    /// fad's launch checks ask whether one path is a directory or inside it
    /// under any spelling (fa-91on): a name that only resembles it is not.
    #[test]
    fn lies_within_compares_identity_as_well_as_bytes() {
        let folds = lies_within_holds_under(&fresh_under(&std::env::temp_dir(), "within"));
        if let (false, Some(parent)) = (folds, FOLDING_FALLBACK) {
            lies_within_holds_under(&fresh_under(Path::new(parent), "within"));
        }
    }

    /// The checks of `lies_within_compares_identity_as_well_as_bytes` in a
    /// layout under `base`. Says whether `base` folds case, that is, whether
    /// the case branch ran.
    fn lies_within_holds_under(base: &Path) -> bool {
        let book = base.join("books").join("myco");
        std::fs::create_dir_all(&book).expect("create book");
        std::fs::create_dir_all(base.join("books").join("myco2")).expect("create neighbour");
        std::fs::write(book.join("book.keys"), b"secret").expect("write keys");
        assert!(lies_within(&book, &book));
        assert!(lies_within(&book.join("book.keys"), &book));
        assert!(
            lies_within(&book.join("new.plan"), &book),
            "a file not made yet"
        );
        assert!(lies_within(&book, base));
        assert!(!lies_within(base, &book));
        assert!(
            !lies_within(&base.join("books").join("myco2"), &book),
            "a name that only begins like the book's"
        );
        assert!(!lies_within(&base.join("books").join("MYCO-copy"), &book));
        #[cfg(not(unix))]
        let folds = false;
        #[cfg(unix)]
        let folds = std::fs::metadata(base.join("BOOKS")).is_ok();
        // Which branch ran is evidence: a case-sensitive volume skips one.
        eprintln!(
            "lies_within_compares_identity_as_well_as_bytes: {}: volume folds case: {folds}",
            base.display()
        );
        if folds {
            assert!(lies_within(&base.join("BOOKS").join("MYCO"), &book));
            assert!(lies_within(&base.join("Books/Myco/book.keys"), &book));
            assert!(lies_within(&book.join("book.keys"), &base.join("BOOKS")));
            assert!(!lies_within(&base.join("BOOKS").join("MYCO2"), &book));
        }
        folds
    }

    /// fa-smz9: a root named at launch (`fa-mcp --files`) travels to fad, which
    /// resolves the session's paths there; the working directory `fa --token`
    /// runs in roots the session too, but does not travel.
    #[test]
    fn only_a_root_named_at_launch_travels_to_fad() {
        let base = std::env::temp_dir().join(format!(
            "fa-authority-named-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let book = base.join("books").join("myco");
        std::fs::create_dir_all(&book).expect("create book");
        let session = || {
            LaunchAuthority::new(book.clone(), None, "agent-7", LaunchProfile::Agent, &[]).unwrap()
        };
        let named = session().with_files(Some(base.clone())).unwrap();
        assert!(named.named_files().is_some());
        assert_eq!(named.named_files(), named.files());
        let working = session().with_working_directory(Some(base.clone()));
        assert!(working.files().is_some());
        assert_eq!(working.named_files(), None);
        assert_eq!(session().with_files(None).unwrap().named_files(), None);
        // Renaming a working-directory root makes it named again.
        let renamed = working.with_files(Some(base.clone())).unwrap();
        assert!(renamed.named_files().is_some());
    }

    /// The registry's own layout (`--book ./books/myco --files .`) puts the
    /// book under the files root. Its storage and key file must stay out of
    /// reach of every caller path, or `document add` could import the key.
    #[test]
    fn files_root_never_reaches_the_book_or_its_key_file() {
        let folds = files_root_guards_hold_under(&fresh_under(&std::env::temp_dir(), "book"));
        if let (false, Some(parent)) = (folds, FOLDING_FALLBACK) {
            files_root_guards_hold_under(&fresh_under(Path::new(parent), "book"));
        }
    }

    /// The checks of `files_root_never_reaches_the_book_or_its_key_file` in
    /// the registry's layout under `base`. Says whether `base` folds case,
    /// that is, whether the case branches ran.
    fn files_root_guards_hold_under(base: &Path) -> bool {
        let book = base.join("books").join("myco");
        std::fs::create_dir_all(&book).expect("create book");
        std::fs::write(book.join("book.keys"), b"secret").expect("write default keys");
        let keys = base.join("keys").join("myco.keys");
        std::fs::create_dir_all(base.join("keys")).expect("create keys dir");
        std::fs::write(&keys, b"secret").expect("write explicit keys");
        std::fs::write(base.join("invoice.txt"), b"invoice").expect("write invoice");
        // Other names for the key files: hard links beside the documents.
        std::fs::create_dir_all(base.join("docs")).expect("create docs");
        std::fs::hard_link(
            book.join("book.keys"),
            base.join("docs").join("default.txt"),
        )
        .expect("link the default keys");
        std::fs::hard_link(&keys, base.join("docs").join("explicit.txt"))
            .expect("link the explicit keys");
        let authority = LaunchAuthority::new(
            book.clone(),
            Some(keys),
            "agent-7",
            LaunchProfile::Agent,
            &[],
        )
        .unwrap()
        .with_files(Some(base.to_path_buf()))
        .expect("a root that contains the book is allowed");
        // Positive: an ordinary document beside the book.
        assert!(
            authority
                .resolve_in_files_root("invoice.txt", false)
                .is_ok()
        );
        // Planted negatives: the book directory, its default key file and the
        // explicit key file are never host files.
        for raw in ["books/myco/book.keys", "books/myco", "keys/myco.keys"] {
            let refused = authority.resolve_in_files_root(raw, false).unwrap_err();
            assert!(
                refused.contains("book directory or its key file"),
                "{raw}: {refused}"
            );
        }
        // Another name for one of them is refused like the name itself: a
        // hard link to either key file and, on a volume that folds case,
        // the same path in another case, including a new file in the book.
        #[cfg(not(unix))]
        let folds = false;
        #[cfg(unix)]
        let folds = {
            let folds = std::fs::metadata(base.join("BOOKS")).is_ok();
            // Which branch ran is evidence: a case-sensitive volume skips one.
            eprintln!(
                "files_root_never_reaches_the_book_or_its_key_file: {}: volume folds case: {folds}",
                base.display()
            );
            let mut names = vec![("docs/default.txt", false), ("docs/explicit.txt", false)];
            let mut in_book = vec![("docs/default.txt", false)];
            if folds {
                names.extend([
                    ("BOOKS/MYCO/book.keys", false),
                    ("Books/Myco", false),
                    ("KEYS/MYCO.KEYS", false),
                    ("BOOKS/MYCO/new.plan", true),
                ]);
                in_book.extend([
                    ("BOOKS/MYCO/book.keys", false),
                    ("Books/Myco", false),
                    ("BOOKS/MYCO/new.plan", true),
                ]);
            }
            for (raw, missing) in names {
                let refused = authority.resolve_in_files_root(raw, missing).unwrap_err();
                assert!(
                    refused.contains("book directory or its key file"),
                    "{raw}: {refused}"
                );
            }
            // The daemon's root knows the book directory and its default keys.
            for (raw, missing) in in_book {
                let refused = resolve_in_daemon_files_root(base, &book, raw, missing).unwrap_err();
                assert!(
                    refused.contains("inside book directory"),
                    "{raw}: {refused}"
                );
            }
            folds
        };
        // A root inside the book directory is refused at launch.
        let inside = LaunchAuthority::new(book.clone(), None, "agent-7", LaunchProfile::Agent, &[])
            .unwrap()
            .with_files(Some(book))
            .map(|_| ())
            .unwrap_err();
        assert!(inside.contains("inside the book directory"), "{inside}");
        folds
    }

    /// A fresh directory for one test, under the system temporary directory.
    fn scratch_root(label: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!(
            "fa-authority-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&base).expect("create scratch root");
        std::fs::canonicalize(&base).expect("canonical scratch root")
    }

    /// What `BookKeys::save` writes: three lines of 64 hex characters.
    const KEY_FILE: &str = "\
0101010101010101010101010101010101010101010101010101010101010101
0202020202020202020202020202020202020202020202020202020202020202
0303030303030303030303030303030303030303030303030303030303030303
";

    /// A book directory as an opened book leaves it: a `store` holding the
    /// store's root file, and the default key file.
    fn plant_book(dir: &Path) {
        std::fs::create_dir_all(dir.join("store")).expect("create book store");
        std::fs::write(dir.join("store").join(STORE_ROOT_FILE), b"slot").expect("write root");
        std::fs::write(dir.join("book.keys"), KEY_FILE).expect("write book keys");
    }

    /// Write `contents` to `path` with unix mode `mode`.
    fn write_with_mode(path: &Path, contents: &str, mode: u32) {
        std::fs::write(path, contents).expect("write file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
                .expect("set mode");
        }
        #[cfg(not(unix))]
        let _ = mode;
    }

    /// fa-1ws6: with books under the files root, a session may name another
    /// book's key file, or any file in its directory, through neither
    /// resolver; nor a copy of a key file kept elsewhere under the root. A
    /// launch root inside another book's directory is refused at launch.
    #[test]
    fn another_books_key_file_under_the_files_root_is_refused() {
        let base = scratch_root("another-book");
        let served = base.join("books").join("myco");
        plant_book(&served);
        let other = base.join("books").join("otherco");
        plant_book(&other);
        std::fs::write(other.join("notes.txt"), b"board minutes").expect("write notes");
        std::fs::write(other.join("store").join("segment-0001"), b"pages").expect("write store");
        std::fs::create_dir_all(other.join("attachments")).expect("create attachments");
        std::fs::create_dir_all(base.join("keys")).expect("create keys dir");
        std::fs::write(base.join("keys").join("otherco.keys"), KEY_FILE).expect("copy keys");
        // A copy padded past 1 KiB with blank lines still loads as keys.
        let padded = format!("{KEY_FILE}{}", "\n".repeat(4096));
        std::fs::write(base.join("keys").join("padded.keys"), padded).expect("pad keys");
        // A principal's signing key, as `fa principal key new --out` writes it.
        let seed = format!("{}\n", "ab".repeat(32));
        write_with_mode(&base.join("keys").join("approver.key"), &seed, 0o600);
        std::fs::write(base.join("invoice.txt"), b"invoice").expect("write invoice");
        let authority =
            LaunchAuthority::new(served.clone(), None, "agent-7", LaunchProfile::Agent, &[])
                .unwrap()
                .with_files(Some(base.clone()))
                .expect("a root that contains the books is allowed");
        // Positive: an ordinary document beside the books, through both.
        assert!(
            authority
                .resolve_in_files_root("invoice.txt", false)
                .is_ok()
        );
        assert!(resolve_in_daemon_files_root(&base, &served, "invoice.txt", false).is_ok());
        // Planted negatives: another book's key file, a file and a new file
        // in its directory, a file of its storage, and a copy of its keys
        // kept outside it. (Its `store` directory itself is refused already,
        // as every directory is.)
        const IN_BOOK: &str = "inside the book directory `otherco`";
        const KEYS: &str = "is a book key file";
        const SIGNING: &str = "is a signing key file";
        for (raw, missing, reason) in [
            ("books/otherco/book.keys", false, IN_BOOK),
            ("books/otherco/notes.txt", false, IN_BOOK),
            ("books/otherco/new.plan", true, IN_BOOK),
            ("books/otherco/store/segment-0001", false, IN_BOOK),
            ("keys/otherco.keys", false, KEYS),
            ("keys/otherco.keys", true, KEYS),
            ("keys/padded.keys", false, KEYS),
            ("keys/approver.key", false, SIGNING),
        ] {
            let refused = authority.resolve_in_files_root(raw, missing).unwrap_err();
            assert!(refused.contains(reason), "launch {raw}: {refused}");
            let refused = resolve_in_daemon_files_root(&base, &served, raw, missing).unwrap_err();
            assert!(refused.contains(reason), "daemon {raw}: {refused}");
        }
        for root in [other.clone(), other.join("attachments")] {
            let refused =
                LaunchAuthority::new(served.clone(), None, "agent-7", LaunchProfile::Agent, &[])
                    .unwrap()
                    .with_files(Some(root.clone()))
                    .map(|_| ())
                    .unwrap_err();
            assert!(
                refused.contains("inside the book directory"),
                "{}: {refused}",
                root.display()
            );
        }
    }

    /// fa-1ws6: `fa --token` takes the working directory as its files root.
    /// Inside another book, or the served one, or gone, that refuses nothing
    /// at launch: the session has no files root, and a host path is refused
    /// with the reason. Outside every book it is the root, as before.
    #[test]
    fn a_working_directory_inside_a_book_withholds_host_files() {
        let base = scratch_root("cwd");
        let served = base.join("books").join("myco");
        let other = base.join("books").join("otherco");
        plant_book(&served);
        plant_book(&other);
        std::fs::create_dir_all(other.join("attachments")).expect("create attachments");
        std::fs::write(base.join("invoice.txt"), b"invoice").expect("write invoice");
        let session = |cwd: &Path| {
            LaunchAuthority::new(served.clone(), None, "agent-7", LaunchProfile::Agent, &[])
                .unwrap()
                .with_working_directory(Some(cwd.to_path_buf()))
        };
        for (cwd, why) in [
            (other.clone(), "lies inside the book directory"),
            (other.join("attachments"), "lies inside the book directory"),
            (served.clone(), "lies inside the book directory"),
            (base.join("gone"), "cannot be a files root"),
        ] {
            let authority = session(&cwd);
            assert_eq!(authority.files(), None, "{}", cwd.display());
            let reason = authority.files_withheld().expect("the reason is kept");
            assert!(reason.starts_with("the working directory"), "{reason}");
            assert!(reason.contains(why), "{reason}");
            assert!(reason.contains("reaches no host file"), "{reason}");
            let refused = authority
                .resolve_in_files_root("invoice.txt", false)
                .unwrap_err();
            assert_eq!(refused, reason);
        }
        let authority = session(&base);
        assert!(authority.files().is_some());
        assert_eq!(authority.files_withheld(), None);
        assert!(
            authority
                .resolve_in_files_root("invoice.txt", false)
                .is_ok()
        );
    }

    /// fa-1ws6: only a real book directory and a file that holds exactly a
    /// key file's contents are refused. Names that resemble them are not.
    #[test]
    fn a_name_that_only_resembles_a_book_is_admitted() {
        let base = scratch_root("resembles");
        let served = base.join("books").join("myco");
        plant_book(&served);
        // A directory named like the books, holding a key file's name.
        std::fs::create_dir_all(base.join("books2")).expect("create books2");
        std::fs::write(
            base.join("books2").join("book.keys.txt"),
            b"key ceremony notes",
        )
        .expect("write notes");
        // A directory whose `store` is a file, not the book's store.
        std::fs::create_dir_all(base.join("archive")).expect("create archive");
        std::fs::write(base.join("archive").join("store"), b"shelf 4").expect("write store");
        std::fs::write(base.join("archive").join("invoice.txt"), b"invoice")
            .expect("write invoice");
        // Hex that is not a key file: a fourth line, or one character short.
        let four = format!("{KEY_FILE}{}\n", "04".repeat(32));
        std::fs::write(base.join("archive").join("digests.txt"), four).expect("write digests");
        let short = KEY_FILE.replacen("0101", "010", 1);
        std::fs::write(base.join("archive").join("short.txt"), short).expect("write short");
        // One 64-hex line that others may read is a digest, not a signing key.
        let digest = format!("{}\n", "cd".repeat(32));
        write_with_mode(&base.join("archive").join("digest.sha256"), &digest, 0o644);
        // A shop's folder holding a `store` folder of photos: no store root
        // file, so no book.
        std::fs::create_dir_all(base.join("shop").join("store")).expect("create shop store");
        std::fs::write(base.join("shop").join("store").join("photo.jpg"), b"jpeg")
            .expect("write photo");
        std::fs::write(base.join("shop").join("prices.txt"), b"prices").expect("write prices");
        let authority =
            LaunchAuthority::new(served.clone(), None, "agent-7", LaunchProfile::Agent, &[])
                .unwrap()
                .with_files(Some(base.clone()))
                .expect("a root that contains the book is allowed");
        for raw in [
            "books2/book.keys.txt",
            "archive/store",
            "archive/invoice.txt",
            "archive/digests.txt",
            "archive/short.txt",
            "archive/digest.sha256",
            "shop/prices.txt",
            "shop/store/photo.jpg",
        ] {
            let resolved = authority.resolve_in_files_root(raw, false);
            assert!(resolved.is_ok(), "launch {raw}: {resolved:?}");
            let resolved = resolve_in_daemon_files_root(&base, &served, raw, false);
            assert!(resolved.is_ok(), "daemon {raw}: {resolved:?}");
        }
        assert!(
            authority
                .resolve_in_files_root("books2/new.plan", true)
                .is_ok()
        );
        LaunchAuthority::new(served.clone(), None, "agent-7", LaunchProfile::Agent, &[])
            .unwrap()
            .with_files(Some(base.join("archive")))
            .expect("a directory holding a file named store is no book");
        LaunchAuthority::new(served, None, "agent-7", LaunchProfile::Agent, &[])
            .unwrap()
            .with_files(Some(base.join("shop")))
            .expect("a directory holding a store folder without its root file is no book");
        assert_eq!(book_directory_holding(&base.join("shop")), None);
    }

    #[test]
    fn files_root_resolver_confines_paths_and_rejects_escapes() {
        let base = std::env::temp_dir().join(format!(
            "fa-authority-files-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let root = base.join("files");
        let sub = root.join("sub");
        std::fs::create_dir_all(&sub).expect("create files root");
        let doc = root.join("invoice.txt");
        std::fs::write(&doc, b"invoice").expect("write invoice");
        let nested = sub.join("nested.txt");
        std::fs::write(&nested, b"nested").expect("write nested");
        let outside = base.join("outside.txt");
        std::fs::write(&outside, b"outside").expect("write outside");

        let no_files = launch(LaunchProfile::Agent, &[]).unwrap();
        assert!(
            no_files
                .resolve_in_files_root("invoice.txt", false)
                .is_err()
        );

        let authority = launch(LaunchProfile::Agent, &[])
            .unwrap()
            .with_files(Some(root.clone()))
            .expect("with_files");
        let canon_root = std::fs::canonicalize(&root).unwrap();
        assert_eq!(authority.files(), Some(canon_root.as_path()));

        // Positive: in-root existing files and missing output leaf.
        assert_eq!(
            authority
                .resolve_in_files_root("invoice.txt", false)
                .expect("in-root file"),
            canon_root.join("invoice.txt")
        );
        assert_eq!(
            authority
                .resolve_in_files_root("sub/nested.txt", false)
                .expect("in-root nested file"),
            canon_root.join("sub").join("nested.txt")
        );
        assert_eq!(
            authority
                .resolve_in_files_root("close.plan", true)
                .expect("in-root output leaf"),
            canon_root.join("close.plan")
        );
        assert!(
            authority
                .resolve_in_files_root("missing.txt", false)
                .is_err()
        );

        // Planted negatives: absolute path, .. escape, option-shaped, directory.
        assert!(
            authority
                .resolve_in_files_root(outside.to_str().unwrap(), false)
                .unwrap_err()
                .contains("absolute path")
        );
        assert!(
            authority
                .resolve_in_files_root(canon_root.join("invoice.txt").to_str().unwrap(), false)
                .unwrap_err()
                .contains("absolute path")
        );
        assert!(
            authority
                .resolve_in_files_root("../outside.txt", false)
                .unwrap_err()
                .contains("..")
        );
        assert!(
            authority
                .resolve_in_files_root("sub/../../outside.txt", false)
                .unwrap_err()
                .contains("..")
        );
        assert!(authority.resolve_in_files_root("-", false).is_err());
        assert!(authority.resolve_in_files_root("--flag", false).is_err());
        assert!(authority.resolve_in_files_root(".", false).is_err());
        assert!(authority.resolve_in_files_root("sub", false).is_err());

        #[cfg(unix)]
        {
            let link = root.join("escape-link.txt");
            std::os::unix::fs::symlink(&outside, &link).expect("create symlink");
            assert!(
                authority
                    .resolve_in_files_root("escape-link.txt", false)
                    .unwrap_err()
                    .contains("symlink")
            );
            assert!(
                authority
                    .resolve_in_files_root("escape-link.txt", true)
                    .unwrap_err()
                    .contains("symlink")
            );
            let dir_link = root.join("dir-link");
            std::os::unix::fs::symlink(&base, &dir_link).expect("create dir symlink");
            assert!(
                authority
                    .resolve_in_files_root("dir-link/outside.txt", false)
                    .unwrap_err()
                    .contains("symlink")
            );
        }
    }
}
