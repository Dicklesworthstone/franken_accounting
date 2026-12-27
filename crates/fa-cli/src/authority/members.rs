//! Operator-selected sources for a single issued consolidation reader.
//! Requests select identities only. Member token secrets are discarded after
//! decoding. The member journal still judges the capability on every read.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use asupersync::Cx;
use fa_model::Id128;
use fa_policy::{Capability, CapabilityToken};

use super::LaunchAuthority;
use crate::json::{self, Json};

pub(crate) struct MemberGrant {
    pub(crate) id: Id128,
    pub(crate) directory: PathBuf,
    pub(crate) capability: Capability,
    pub(crate) principal: String,
}

/// Trusted launch configuration. Only the named group capability can use it.
pub struct MemberAccess {
    group_capability: [u8; 32],
    grants: BTreeMap<String, MemberGrant>,
}

impl std::fmt::Debug for MemberAccess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemberAccess")
            .field("members", &self.grants.len())
            .finish_non_exhaustive()
    }
}

fn exact_fields(value: &Json, names: &[&str]) -> Result<(), String> {
    if let Json::Obj(fields) = value
        && fields.len() == names.len()
        && names.iter().all(|key| value.get(key).is_some())
    {
        return Ok(());
    }
    Err(format!("expected exactly {}", names.join(", ")))
}

fn string<'a>(value: &'a Json, key: &str) -> Result<&'a str, String> {
    value
        .get(key)
        .and_then(Json::as_str)
        .filter(|s| !s.is_empty() && *s == s.trim())
        .ok_or_else(|| format!("expected a nonempty {key} string"))
}

fn launch_path(cx: &Cx, path: &Path, files: Option<&Path>) -> Result<PathBuf, String> {
    cx.checkpoint()
        .map_err(|_| "member configuration cancelled")?;
    let canonical = path
        .canonicalize()
        .map_err(|_| "unavailable member configuration path")?;
    if !path.is_absolute() || canonical != path {
        return Err("use absolute canonical paths without symlinks for member access".into());
    }
    // Under any spelling, not only the bytes given (fa-91on).
    if files.is_some_and(|root| super::lies_within(path, root) || super::lies_within(root, path)) {
        return Err("member paths must be separate from --files-root".into());
    }
    Ok(canonical)
}

fn bounded_file(cx: &Cx, path: &Path, limit: usize) -> Result<Vec<u8>, String> {
    cx.checkpoint()
        .map_err(|_| "member configuration cancelled")?;
    if !path.is_file() {
        return Err("member access requires regular configuration and token files".into());
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| file.take((limit + 1) as u64).read_to_end(&mut bytes))
        .map_err(|_| "cannot read member configuration or token")?;
    if bytes.len() > limit {
        return Err("member configuration or token exceeds its size limit".into());
    }
    Ok(bytes)
}

impl MemberAccess {
    /// Load the launcher's mapping once, before the socket begins serving.
    pub fn load(
        cx: &Cx,
        path: &Path,
        group: Id128,
        files: Option<&Path>,
    ) -> Result<Arc<Self>, String> {
        let path = launch_path(cx, path, files)?;
        let bytes = bounded_file(cx, &path, 1024 * 1024)?;
        let config = json::parse(std::str::from_utf8(&bytes).map_err(|_| "expected UTF-8")?)
            .map_err(|_| "invalid member access JSON")?;
        exact_fields(&config, &["group_capability", "members"])?;
        let group_capability =
            crate::cli::parse_digest(string(&config, "group_capability")?, "group_capability")
                .map_err(|_| "group_capability must be the 64-hex group token commitment")?;
        let members = config
            .get("members")
            .and_then(Json::as_arr)
            .filter(|rows| (2..=1024).contains(&rows.len()))
            .ok_or("expected 2 through 1024 member grants")?;
        let mut grants = BTreeMap::new();
        let mut identities = BTreeSet::from([group]);
        let mut directories = BTreeSet::new();
        for row in members {
            exact_fields(row, &["entity", "book_id", "directory", "token"])?;
            let entity = string(row, "entity")?;
            let raw = string(row, "book_id")?;
            let id = Id128(
                u128::from_str_radix(raw, 16)
                    .map_err(|_| "invalid member book_id")?
                    .to_be_bytes(),
            );
            if id.to_hex() != raw || !identities.insert(id) || grants.contains_key(entity) {
                return Err(
                    "use distinct entities and canonical member IDs different from the group"
                        .into(),
                );
            }
            let directory = launch_path(cx, Path::new(string(row, "directory")?), files)?;
            if !directory.is_dir() || !directories.insert(directory.clone()) {
                return Err("expected distinct member directories".into());
            }
            let token_file = launch_path(cx, Path::new(string(row, "token")?), files)?;
            let token = CapabilityToken::decode(&bounded_file(
                cx,
                &token_file,
                fa_policy::capability::MAX_TOKEN_BYTES,
            )?)
            .map_err(|_| "invalid member reader token")?;
            let capability = token.capability();
            if !capability
                .books()
                .is_some_and(|books| books.len() == 1 && books.contains(&id))
                || capability.ops().len() != 1
                || fa_policy::admit_read(capability, capability.holder(), id)
                    .and_then(|()| {
                        fa_policy::reach(capability, &fa_policy::Reach::whole_book(true), None)
                    })
                    .is_err()
            {
                return Err(
                    "issue a whole-book token with --book-scope and only --op read for each member"
                        .into(),
                );
            }
            grants.insert(
                entity.to_owned(),
                MemberGrant {
                    id,
                    directory,
                    capability: capability.clone(),
                    principal: token.principal().to_owned(),
                },
            );
        }
        Ok(Arc::new(Self {
            group_capability,
            grants,
        }))
    }

    /// Attach only to the exact issued session, never by principal name alone.
    pub fn bind(self: &Arc<Self>, mut authority: LaunchAuthority) -> LaunchAuthority {
        let group = authority.capability();
        authority.member_access = if authority.issued() == Some(self.group_capability)
            && self.grants.values().all(|grant| {
                grant.principal == authority.principal()
                    && grant.capability.holder() == group.holder()
                    && grant.capability.profile() == group.profile()
                    && grant.capability.operator_kind() == group.operator_kind()
            }) {
            Some(Arc::clone(self))
        } else {
            None
        };
        authority
    }

    pub(crate) fn resolve(&self, entity: &str, id: &str) -> Option<&MemberGrant> {
        self.grants
            .get(entity)
            .filter(|grant| grant.id.to_hex() == id)
    }
}
