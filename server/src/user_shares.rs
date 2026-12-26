//! Local user shares (SHARING-PLAN D1): an owner shares a path in their home with another
//! local user. Rows live in `<data>/user-shares.toml`, one `[[share]]` per row.
//!
//! `UserShares` is storage only. The policy for owner-made rows (S7) is in `create`, `revoke` and
//! `list_mine` below; they never call `check_home_grant` (decision D2).
//! Federated shares stay in `peer-grants.toml` and public links stay in `shares.toml`.

use std::{
    fs,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use crate::{
    config::{Access, Config, Token},
    error::{Result, VaultError},
    paths,
    store::Store,
    util,
};

const SHARES_FILE: &str = "user-shares.toml";

/// One row of `user-shares.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserShare {
    pub id: String,
    /// Local user name of the owner (the person whose home holds `path`).
    pub owner: String,
    /// Normalized relative path inside the owner's home.
    pub path: String,
    /// Local user name of the recipient.
    pub grantee: String,
    /// `read` or `readwrite`. The effective level is capped by the owner's current access.
    pub access: Access,
    pub created_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<u64>,
}

impl UserShare {
    /// Not revoked as of `now`.
    pub fn active_at(&self, now: u64) -> bool {
        self.revoked_at.is_none_or(|r| r > now)
    }
}

/// `<data>/user-shares.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserShares {
    #[serde(default, rename = "share", skip_serializing_if = "Vec::is_empty")]
    pub shares: Vec<UserShare>,
}

fn storage_err(path: &Path, e: impl std::fmt::Display) -> VaultError {
    eprintln!("vault: user shares {}: {e}", path.display());
    VaultError::internal("storage error")
}

impl UserShares {
    pub fn path(data_dir: &Path) -> PathBuf {
        data_dir.join(SHARES_FILE)
    }

    /// Load the file; a missing file means an empty table. A damaged file is an error, so callers
    /// fail closed.
    pub fn load(data_dir: &Path) -> Result<UserShares> {
        let path = Self::path(data_dir);
        match fs::read_to_string(&path) {
            Ok(text) => toml::from_str(&text).map_err(|e| storage_err(&path, e)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(UserShares::default()),
            Err(e) => Err(storage_err(&path, e)),
        }
    }

    /// Atomic write (temp file 0600, fsync, rename), the same way `PeerGrants::save` writes.
    pub fn save(&self, data_dir: &Path) -> Result<()> {
        let path = Self::path(data_dir);
        let text = toml::to_string_pretty(self).map_err(|e| storage_err(&path, e))?;
        let tmp = data_dir.join(format!(".user-shares.toml.{}.tmp", util::b64url(&util::random_bytes::<6>())));
        let result = (|| -> std::io::Result<()> {
            let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
            f.write_all(text.as_bytes())?;
            f.sync_all()?;
            drop(f);
            fs::rename(&tmp, &path)
        })();
        if let Err(e) = result {
            let _ = fs::remove_file(&tmp);
            return Err(storage_err(&path, e));
        }
        Ok(())
    }

    /// Add a row with a fresh id. `path` is normalized here; returns the new id.
    pub fn add(&mut self, owner: &str, path: &str, grantee: &str, access: Access, now: u64) -> Result<String> {
        let path = paths::normalize(path)?;
        let id = format!("us_{}", util::b64url(&util::random_bytes::<9>()));
        self.shares.push(UserShare {
            id: id.clone(),
            owner: owner.to_string(),
            path,
            grantee: grantee.to_string(),
            access,
            created_at: now,
            revoked_at: None,
        });
        Ok(id)
    }

    /// Every row the owner created, revoked or not.
    pub fn list_by_owner(&self, owner: &str) -> Vec<UserShare> {
        self.shares.iter().filter(|s| s.owner == owner).cloned().collect()
    }

    /// Active rows (not revoked at `now`) whose recipient is `grantee`.
    pub fn list_for_grantee(&self, grantee: &str, now: u64) -> Vec<UserShare> {
        self.shares.iter().filter(|s| s.grantee == grantee && s.active_at(now)).cloned().collect()
    }

    /// Mark the row `id` revoked at `now`, only when `owner` created it. Returns true when a row
    /// was revoked; false when there is no such row for this owner or it is already revoked.
    pub fn revoke(&mut self, id: &str, owner: &str, now: u64) -> bool {
        match self.shares.iter_mut().find(|s| s.id == id && s.owner == owner) {
            Some(s) if s.revoked_at.is_none() => {
                s.revoked_at = Some(now);
                true
            }
            _ => false,
        }
    }
}

/// Serializes read-modify-write of `user-shares.toml` inside this process.
static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn lock() -> std::sync::MutexGuard<'static, ()> {
    LOCK.lock().unwrap_or_else(|p| p.into_inner())
}

/// Compare two paths, ignoring the case of the first component (the home name).
fn same_path(a: &str, b: &str) -> bool {
    let (ah, ar) = a.split_once('/').unwrap_or((a, ""));
    let (bh, br) = b.split_once('/').unwrap_or((b, ""));
    ah.eq_ignore_ascii_case(bh) && ar == br
}

/// Create a share of `path` (a file or folder in the caller's own home) for the local
/// user `grantee`, `read` or `readwrite`. Returns the new row id, or the id of the existing active row for the same
/// owner, path and grantee.
///
/// Rules: the caller must be the owner of the home the path lies in (own login or one of the
/// owner's own tokens; an admin, another user or another user's token is refused); the caller's
/// scope must reach the path (`Store::share_target`, which also needs it to exist); the grantee
/// must be an active local user other than the owner. A `readwrite` share needs the owner to hold
/// readwrite on the path (the same F1 check as every share) and is capped at use time by the
/// owner's current access.
pub fn create(cfg: &Config, store: &Store, caller: &Token, path: &str, grantee: &str, access: Access, now: u64) -> Result<String> {
    let rel = paths::normalize(path)?;
    if rel.is_empty() {
        return Err(VaultError::bad_request("a share path is required"));
    }
    let owner = crate::config::home_owner(cfg, &rel)
        .ok_or_else(|| VaultError::forbidden("only a path inside your own home folder can be shared"))?;
    if !owner.eq_ignore_ascii_case(&caller.user) {
        return Err(VaultError::forbidden(format!(
            "only the owner of '{owner}' can share inside it (docs/PRIVATE-HOMES.md)"
        )));
    }
    let owner_user = cfg.users.iter().find(|u| u.name.eq_ignore_ascii_case(owner));
    if !owner_user.is_some_and(|u| u.is_active()) {
        return Err(VaultError::forbidden("the owner is not an active user"));
    }
    if grantee.is_empty() || grantee.eq_ignore_ascii_case(owner) {
        return Err(VaultError::bad_request("the recipient must be another local user"));
    }
    let g = cfg
        .users
        .iter()
        .find(|u| u.name.eq_ignore_ascii_case(grantee) && u.is_active())
        .ok_or_else(|| VaultError::bad_request(format!("no active local user '{grantee}'")))?;
    // Caller (token scope included) must reach the path with read access; also checks existence.
    let (target, _kind) = store.share_target(caller, &rel)?;
    // F1: handing data out needs readwrite on the path, the same rule as public links.
    if !caller.grants.iter().any(|g| g.access == Access::ReadWrite && paths::covers(&g.folder, &target)) {
        return Err(VaultError::forbidden(format!("sharing '{target}' needs a readwrite grant covering it")));
    }
    let owner_l = owner.to_ascii_lowercase();
    let grantee_l = g.name.to_ascii_lowercase();
    let _guard = lock();
    let mut table = UserShares::load(store.data_dir())?;
    if let Some(s) = table
        .shares
        .iter()
        .find(|s| s.owner == owner_l && s.grantee == grantee_l && same_path(&s.path, &target) && s.access == access && s.active_at(now))
    {
        return Ok(s.id.clone());
    }
    let id = table.add(&owner_l, &target, &grantee_l, access, now)?;
    table.save(store.data_dir())?;
    Ok(id)
}

/// Revoke row `id` at `now`. Only the owner of the row, and only with a principal whose scope
/// still covers the row's path (a narrowed token cannot cut off shares outside its scope). A
/// refusal looks like an unknown id.
pub fn revoke(store: &Store, caller: &Token, id: &str, now: u64) -> Result<()> {
    let nf = || VaultError::not_found(format!("no share '{id}'"));
    let owner_l = caller.user.to_ascii_lowercase();
    let _guard = lock();
    let mut table = UserShares::load(store.data_dir())?;
    let row = table.shares.iter().find(|s| s.id == id && s.owner == owner_l).ok_or_else(nf)?;
    if crate::store::access_for(caller, &row.path).is_none() {
        return Err(nf());
    }
    if !table.revoke(id, &owner_l, now) {
        return Err(nf());
    }
    table.save(store.data_dir())
}

/// Paths shared with `user` that work right now (S8), each with its EFFECTIVE access: the row is
/// active at `now`, its owner is an active local user other than `user`, the path lies in the
/// owner's home, and the owner's own grants still cover it. The effective access is the lower of
/// the share's access and the owner's CURRENT access on the path, recomputed on every call, so an
/// owner downgrade lowers it at once. A damaged table gives nothing. One entry per row.
pub fn active_shares_for(cfg: &Config, store: &Store, user: &str, now: u64) -> Vec<(String, Access)> {
    let Ok(table) = UserShares::load(store.data_dir()) else { return Vec::new() };
    let me = user.to_ascii_lowercase();
    table
        .shares
        .iter()
        .filter(|s| s.grantee.eq_ignore_ascii_case(&me) && s.active_at(now) && !s.owner.eq_ignore_ascii_case(&me))
        .filter_map(|s| {
            let in_home = s.path.split('/').next().is_some_and(|h| h.eq_ignore_ascii_case(&s.owner));
            let owner = cfg.users.iter().find(|u| u.name.eq_ignore_ascii_case(&s.owner))?;
            if !in_home || !owner.is_active() {
                return None;
            }
            let have = owner.grants.iter().filter(|g| paths::covers(&g.folder, &s.path)).map(|g| g.access).max()?;
            Some((s.path.clone(), s.access.min(have)))
        })
        .collect()
}

/// The paths of `active_shares_for`, whatever their access.
pub fn active_paths_for(cfg: &Config, store: &Store, user: &str, now: u64) -> Vec<String> {
    active_shares_for(cfg, store, user, now).into_iter().map(|(p, _)| p).collect()
}

/// Rows the caller owns (revoked ones included) that the caller's scope still reaches.
pub fn list_mine(store: &Store, caller: &Token) -> Result<Vec<UserShare>> {
    let owner_l = caller.user.to_ascii_lowercase();
    let table = UserShares::load(store.data_dir())?;
    Ok(table
        .list_by_owner(&owner_l)
        .into_iter()
        .filter(|s| crate::store::access_for(caller, &s.path).is_some())
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("user-shares-{tag}-{}", util::b64url(&util::random_bytes::<6>())));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn user_shares_round_trip() {
        let dir = temp_dir("roundtrip");
        let mut t = UserShares::default();
        let id = t.add("alice", "projects/x.md", "bob", Access::Read, 100).unwrap();
        t.save(&dir).unwrap();
        let loaded = UserShares::load(&dir).unwrap();
        assert_eq!(loaded, t);
        assert_eq!(loaded.shares.len(), 1);
        assert_eq!(loaded.shares[0].id, id);
        assert_eq!(loaded.shares[0].path, "projects/x.md");
        assert_eq!(loaded.shares[0].revoked_at, None);
        let mode = fs::metadata(UserShares::path(&dir)).unwrap().permissions();
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(mode.mode() & 0o777, 0o600);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn user_shares_missing_file_is_empty() {
        let dir = temp_dir("missing");
        let t = UserShares::load(&dir).unwrap();
        assert!(t.shares.is_empty());
        assert!(t.list_by_owner("alice").is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn user_shares_atomic_save_leaves_no_temp_file() {
        let dir = temp_dir("atomic");
        let mut t = UserShares::default();
        t.add("alice", "a.md", "bob", Access::Read, 1).unwrap();
        t.save(&dir).unwrap();
        t.add("alice", "b.md", "bob", Access::Read, 2).unwrap();
        t.save(&dir).unwrap();
        let names: Vec<String> = fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        assert_eq!(names, vec![SHARES_FILE.to_string()]);
        assert_eq!(UserShares::load(&dir).unwrap().shares.len(), 2);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn user_shares_revoke_only_by_owner() {
        let mut t = UserShares::default();
        let id = t.add("alice", "a.md", "bob", Access::Read, 1).unwrap();
        assert!(!t.revoke(&id, "bob", 5), "recipient cannot revoke");
        assert!(!t.revoke(&id, "carol", 5), "other user cannot revoke");
        assert!(!t.revoke("us_nope", "alice", 5), "unknown id");
        assert_eq!(t.shares[0].revoked_at, None);
        assert!(t.revoke(&id, "alice", 5));
        assert_eq!(t.shares[0].revoked_at, Some(5));
        assert!(!t.revoke(&id, "alice", 9), "already revoked");
        assert_eq!(t.shares[0].revoked_at, Some(5));
    }

    #[test]
    fn user_shares_list_for_grantee_hides_revoked() {
        let mut t = UserShares::default();
        let keep = t.add("alice", "a.md", "bob", Access::Read, 1).unwrap();
        let gone = t.add("alice", "b.md", "bob", Access::Read, 1).unwrap();
        t.add("alice", "c.md", "carol", Access::Read, 1).unwrap();
        assert_eq!(t.list_for_grantee("bob", 2).len(), 2);
        assert!(t.revoke(&gone, "alice", 3));
        let before = t.list_for_grantee("bob", 2);
        assert_eq!(before.len(), 2, "revocation at 3 is not yet in effect at 2");
        let after = t.list_for_grantee("bob", 3);
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].id, keep);
        assert_eq!(t.list_for_grantee("carol", 3).len(), 1);
        assert_eq!(t.list_by_owner("alice").len(), 3, "owner still sees revoked rows");
    }
}
