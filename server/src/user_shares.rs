//! Local user shares (SHARING-PLAN D1): an owner shares a path in their home with another
//! local user. Rows live in `<data>/user-shares/<owner>.toml`, one file per owner, one
//! `[[share]]` per row. Every file is written by the server (atomic, mode 600, under the
//! process lock). Was one `<data>/user-shares.toml`, split once at startup by `migrate`.
//!
//! - A file holds only rows whose `owner` is the file's user; any other row makes the file
//!   damaged. A damaged file gives nothing for that owner only, and is never overwritten.
//! - While the old `user-shares.toml` still exists (not split yet), no local share is read.
//! - A row id that appears under two owners is refused for both (never shadowed).
//! - Deleting a user removes their file and every row that names them as recipient
//!   (`forget_user`), so a new user with the same name inherits nothing.
//!
//! `UserShares` is the in-memory rows. The policy for owner-made rows (S7) is in `create`,
//! `revoke` and `list_mine` below; they never call `check_home_grant` (decision D2).
//! Federated shares stay in `peer-grants.toml` and public links in `shares/<user>.toml`.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use crate::{
    config::{Access, Config, Token},
    error::{Result, VaultError},
    paths,
    share::write_private,
    store::Store,
    util,
};

/// Directory of the per-owner files, under the data dir.
pub const DIR: &str = "user-shares";
/// The single file of earlier versions; split into `DIR` by `migrate`.
const LEGACY_FILE: &str = "user-shares.toml";

/// One row of an owner's file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserShare {
    pub id: String,
    /// Local user name of the owner (the person whose home holds `path`). Always the file's owner.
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

/// The rows of one or more owners, in memory. `save` writes each owner's rows to that owner's file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserShares {
    #[serde(default, rename = "share", skip_serializing_if = "Vec::is_empty")]
    pub shares: Vec<UserShare>,
}

/// The on-disk shape of one owner's file (the same `[[share]]` table as the old single file).
#[derive(Debug, Default, Serialize, Deserialize)]
struct OwnerFile {
    #[serde(default, rename = "share", skip_serializing_if = "Vec::is_empty")]
    shares: Vec<UserShare>,
}

fn storage_err(path: &Path, e: impl std::fmt::Display) -> VaultError {
    eprintln!("vault: user shares {}: {e}", path.display());
    VaultError::internal("storage error")
}

/// True while the old single file is still there (not split yet, or the split failed).
fn legacy_pending(data_dir: &Path) -> bool {
    data_dir.join(LEGACY_FILE).try_exists().unwrap_or(true)
}

/// `<data>/user-shares/<owner>.toml`, or None when the owner name cannot be a file name.
pub fn owner_file(data_dir: &Path, owner: &str) -> Option<PathBuf> {
    crate::hooks::owner_ok(owner).then(|| data_dir.join(DIR).join(format!("{owner}.toml")))
}

/// Parse one owner's file. A missing file is empty. A row whose owner is not the file's owner
/// makes the whole file damaged.
fn read_file(path: &Path, owner: &str) -> Result<UserShares> {
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(UserShares::default()),
        Err(e) => return Err(storage_err(path, e)),
    };
    let f: OwnerFile = toml::from_str(&text).map_err(|e| storage_err(path, e))?;
    if f.shares.iter().any(|s| s.owner != owner) {
        return Err(storage_err(path, "holds a row of another owner"));
    }
    Ok(UserShares { shares: f.shares })
}

/// Write one owner's rows. No rows: the file is removed. Atomic, mode 600.
fn write_file(data_dir: &Path, owner: &str, table: &UserShares) -> Result<()> {
    let path = owner_file(data_dir, owner).ok_or_else(|| storage_err(data_dir, "owner has no file name"))?;
    if table.shares.iter().any(|s| s.owner != owner) {
        return Err(storage_err(&path, "row of another owner"));
    }
    if table.shares.is_empty() {
        return match fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(storage_err(&path, e)),
            _ => Ok(()),
        };
    }
    let text = toml::to_string(&OwnerFile { shares: table.shares.clone() }).map_err(|e| storage_err(&path, e))?;
    write_private(&path, text.as_bytes()).map_err(|e| storage_err(&path, e))
}

/// Every owner file in `DIR` as (owner, path), sorted. Files whose name is not a valid owner are
/// skipped.
fn owner_files(data_dir: &Path) -> Result<Vec<(String, PathBuf)>> {
    let dir = data_dir.join(DIR);
    let entries = match fs::read_dir(&dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(storage_err(&dir, e)),
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().is_none_or(|x| x != "toml") {
            continue;
        }
        let Some(owner) = path.file_stem().and_then(|s| s.to_str()).map(str::to_string) else { continue };
        if crate::hooks::owner_ok(&owner) {
            out.push((owner, path));
        }
    }
    out.sort();
    Ok(out)
}

/// Drop every row whose id appears more than once across owners: a duplicate is refused for all
/// of them, never shadowed.
fn drop_duplicate_ids(rows: Vec<UserShare>) -> Vec<UserShare> {
    let mut counts: HashMap<String, usize> = HashMap::new();
    for r in &rows {
        *counts.entry(r.id.clone()).or_insert(0) += 1;
    }
    rows.into_iter()
        .filter(|r| {
            let dup = counts.get(&r.id).copied().unwrap_or(0) > 1;
            if dup {
                eprintln!("vault: user share id {} is used by more than one row; refused", r.id);
            }
            !dup
        })
        .collect()
}

impl UserShares {
    /// Load every owner's rows. A damaged owner file is logged and gives nothing for that owner.
    /// While the old `user-shares.toml` is unsplit, this is an error (nothing is granted).
    pub fn load(data_dir: &Path) -> Result<UserShares> {
        if legacy_pending(data_dir) {
            eprintln!("vault: {LEGACY_FILE} is not split yet; no local share is used");
            return Err(VaultError::internal("storage error"));
        }
        let mut rows = Vec::new();
        for (owner, path) in owner_files(data_dir)? {
            if let Ok(table) = read_file(&path, &owner) {
                rows.extend(table.shares);
            }
        }
        Ok(UserShares { shares: rows })
    }

    /// Load one owner's rows. A damaged file is an error for that owner only; the caller must not
    /// save over it.
    pub fn load_owner(data_dir: &Path, owner: &str) -> Result<UserShares> {
        if legacy_pending(data_dir) {
            return Err(VaultError::internal("storage error"));
        }
        let path = owner_file(data_dir, owner).ok_or_else(|| storage_err(data_dir, "owner has no file name"))?;
        read_file(&path, owner)
    }

    /// Write every owner that has rows in this table, one file each. Owners with no rows in the
    /// table are not touched.
    pub fn save(&self, data_dir: &Path) -> Result<()> {
        if legacy_pending(data_dir) {
            return Err(VaultError::internal("storage error"));
        }
        let owners: BTreeSet<&str> = self.shares.iter().map(|s| s.owner.as_str()).collect();
        for owner in owners {
            self.write_owner_rows(data_dir, owner)?;
        }
        Ok(())
    }

    /// Write one owner's rows only (rows of other owners in this table are ignored).
    pub fn save_owner(&self, data_dir: &Path, owner: &str) -> Result<()> {
        if legacy_pending(data_dir) {
            return Err(VaultError::internal("storage error"));
        }
        self.write_owner_rows(data_dir, owner)
    }

    fn write_owner_rows(&self, data_dir: &Path, owner: &str) -> Result<()> {
        let rows: Vec<UserShare> = self.shares.iter().filter(|s| s.owner == owner).cloned().collect();
        write_file(data_dir, owner, &UserShares { shares: rows })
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

/// Split `<data>/user-shares.toml` into `user-shares/<owner>.toml`, once. Every row is kept: the
/// old file is renamed to `user-shares.toml.migrated-<unix time>` (mode 600), never deleted. Any
/// problem stops the split before a file is written, so the old file stays and no local share is
/// read (fail closed). A row already in an owner's file with the same values is skipped, so
/// running this again is harmless. Returns the number of rows written. Takes `LOCK` itself.
pub fn migrate(data_dir: &Path) -> std::result::Result<usize, String> {
    use std::os::unix::fs::PermissionsExt;
    let legacy = data_dir.join(LEGACY_FILE);
    let text = match fs::read_to_string(&legacy) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(format!("{LEGACY_FILE}: {e}")),
    };
    let old: UserShares = toml::from_str(&text).map_err(|e| format!("{LEGACY_FILE}: {e}; nothing was changed"))?;
    let _guard = lock();
    let mut groups: BTreeMap<String, Vec<UserShare>> = BTreeMap::new();
    for mut row in old.shares {
        let owner = row.owner.to_ascii_lowercase();
        if owner_file(data_dir, &owner).is_none() {
            return Err(format!("{LEGACY_FILE}: row '{}' has an owner that is not a valid user name; nothing was changed", row.id));
        }
        row.owner = owner.clone();
        groups.entry(owner).or_default().push(row);
    }
    // Check every write before making any.
    let mut out: Vec<(String, UserShares)> = Vec::new();
    let mut moved = 0;
    for (owner, rows) in groups {
        let path = owner_file(data_dir, &owner).ok_or_else(|| format!("{LEGACY_FILE}: owner '{owner}' has no file name; nothing was changed"))?;
        let mut have = read_file(&path, &owner).map_err(|_| format!("{}: damaged; nothing was changed", path.display()))?;
        for row in rows {
            match have.shares.iter().find(|h| h.id == row.id) {
                Some(h) if *h == row => {}
                Some(_) => return Err(format!("{LEGACY_FILE}: row '{}' is already in {} with other values; nothing was changed", row.id, path.display())),
                None => {
                    have.shares.push(row);
                    moved += 1;
                }
            }
        }
        out.push((owner, have));
    }
    for (owner, table) in &out {
        write_file(data_dir, owner, table).map_err(|e| format!("writing the shares of '{owner}': {}", e.message))?;
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let backup = data_dir.join(format!("{LEGACY_FILE}.migrated-{now}"));
    fs::rename(&legacy, &backup).map_err(|e| format!("renaming {LEGACY_FILE}: {e}"))?;
    fs::set_permissions(&backup, fs::Permissions::from_mode(0o600)).map_err(|e| format!("backup {}: {e}", backup.display()))?;
    Ok(moved)
}

/// Remove everything kept for a deleted user (names can be reused): their own file, every row
/// granted to them in the other owners' files, and their rows in the old file if it is still
/// there. A damaged other-owner file is logged and left as it is (it gives nothing). Caller holds
/// `access.lock`.
pub fn forget_user(data_dir: &Path, user: &str) -> Result<()> {
    let _guard = lock();
    let me = user.to_ascii_lowercase();
    if let Some(path) = owner_file(data_dir, &me) {
        match fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(storage_err(&path, e)),
            _ => {}
        }
    }
    for (owner, path) in owner_files(data_dir)? {
        let Ok(mut table) = read_file(&path, &owner) else {
            eprintln!("vault: user shares {} is damaged; rows to '{me}' in it are not removed", path.display());
            continue;
        };
        let before = table.shares.len();
        table.shares.retain(|s| !s.grantee.eq_ignore_ascii_case(&me));
        if table.shares.len() != before {
            write_file(data_dir, &owner, &table)?;
        }
    }
    let legacy = data_dir.join(LEGACY_FILE);
    let text = match fs::read_to_string(&legacy) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(storage_err(&legacy, e)),
    };
    let mut old: UserShares = toml::from_str(&text).map_err(|e| storage_err(&legacy, e))?;
    let before = old.shares.len();
    old.shares.retain(|s| !s.owner.eq_ignore_ascii_case(&me) && !s.grantee.eq_ignore_ascii_case(&me));
    if old.shares.len() != before {
        let out = toml::to_string(&old).map_err(|e| storage_err(&legacy, e))?;
        write_private(&legacy, out.as_bytes()).map_err(|e| storage_err(&legacy, e))?;
    }
    Ok(())
}

/// Serializes read-modify-write of the per-owner files inside this process.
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
    let mut table = UserShares::load_owner(store.data_dir(), &owner_l)?;
    if let Some(s) = table
        .shares
        .iter()
        .find(|s| s.owner == owner_l && s.grantee == grantee_l && same_path(&s.path, &target) && s.access == access && s.active_at(now))
    {
        return Ok(s.id.clone());
    }
    let id = table.add(&owner_l, &target, &grantee_l, access, now)?;
    table.save_owner(store.data_dir(), &owner_l)?;
    Ok(id)
}

/// Revoke row `id` at `now`. Only the owner of the row, and only with a principal whose scope
/// still covers the row's path (a narrowed token cannot cut off shares outside its scope). A
/// refusal looks like an unknown id.
pub fn revoke(store: &Store, caller: &Token, id: &str, now: u64) -> Result<()> {
    let nf = || VaultError::not_found(format!("no share '{id}'"));
    let owner_l = caller.user.to_ascii_lowercase();
    let _guard = lock();
    let mut table = UserShares::load_owner(store.data_dir(), &owner_l)?;
    let row = table.shares.iter().find(|s| s.id == id && s.owner == owner_l).ok_or_else(nf)?;
    if crate::store::access_for(caller, &row.path).is_none() {
        return Err(nf());
    }
    if !table.revoke(id, &owner_l, now) {
        return Err(nf());
    }
    table.save_owner(store.data_dir(), &owner_l)
}

/// Paths shared with `user` that work right now (S8), each with its EFFECTIVE access: the row is
/// active at `now`, its owner is an active local user other than `user`, the path lies in the
/// owner's home, and the owner's own grants still cover it. The effective access is the lower of
/// the share's access and the owner's CURRENT access on the path, recomputed on every call, so an
/// owner downgrade lowers it at once. A damaged file gives nothing for its owner, and a row id
/// used twice gives nothing. One entry per row.
pub fn active_shares_for(cfg: &Config, store: &Store, user: &str, now: u64) -> Vec<(String, Access)> {
    let Ok(table) = UserShares::load(store.data_dir()) else { return Vec::new() };
    let rows = drop_duplicate_ids(table.shares);
    let me = user.to_ascii_lowercase();
    rows.iter()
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
    let table = UserShares::load_owner(store.data_dir(), &owner_l)?;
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
    fn user_shares_round_trip_per_owner() {
        let dir = temp_dir("roundtrip");
        let mut t = UserShares::default();
        let id = t.add("alice", "projects/x.md", "bob", Access::Read, 100).unwrap();
        t.save_owner(&dir, "alice").unwrap();
        let loaded = UserShares::load_owner(&dir, "alice").unwrap();
        assert_eq!(loaded, t);
        assert_eq!(loaded.shares[0].id, id);
        assert_eq!(loaded.shares[0].path, "projects/x.md");
        assert_eq!(loaded.shares[0].revoked_at, None);
        let p = owner_file(&dir, "alice").unwrap();
        assert!(p.ends_with("user-shares/alice.toml"));
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn user_shares_missing_file_is_empty() {
        let dir = temp_dir("missing");
        assert!(UserShares::load_owner(&dir, "alice").unwrap().shares.is_empty());
        assert!(UserShares::load(&dir).unwrap().shares.is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn user_shares_atomic_save_leaves_no_temp_file() {
        let dir = temp_dir("atomic");
        let mut t = UserShares::default();
        t.add("alice", "a.md", "bob", Access::Read, 1).unwrap();
        t.save_owner(&dir, "alice").unwrap();
        t.add("alice", "b.md", "bob", Access::Read, 2).unwrap();
        t.save_owner(&dir, "alice").unwrap();
        let names: Vec<String> = fs::read_dir(dir.join(DIR)).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        assert_eq!(names, vec!["alice.toml".to_string()]);
        assert_eq!(UserShares::load_owner(&dir, "alice").unwrap().shares.len(), 2);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn user_shares_damaged_owner_file_gives_nothing_and_is_kept() {
        let dir = temp_dir("damaged");
        let mut t = UserShares::default();
        t.add("alice", "a.md", "bob", Access::Read, 1).unwrap();
        t.save_owner(&dir, "alice").unwrap();
        let bad = owner_file(&dir, "bob").unwrap();
        fs::create_dir_all(bad.parent().unwrap()).unwrap();
        fs::write(&bad, "[[share]]\nid = = =\n").unwrap();
        assert!(UserShares::load_owner(&dir, "bob").is_err(), "a damaged file refuses for its owner");
        assert_eq!(UserShares::load(&dir).unwrap().shares.len(), 1, "the other owner still works");
        assert!(fs::read_to_string(&bad).unwrap().contains("= = ="), "the damaged file is not overwritten");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn user_shares_row_of_another_owner_makes_file_damaged() {
        let dir = temp_dir("wrong-owner");
        let mut t = UserShares::default();
        t.add("mallory", "a.md", "bob", Access::Read, 1).unwrap();
        fs::create_dir_all(dir.join(DIR)).unwrap();
        fs::write(owner_file(&dir, "alice").unwrap(), toml::to_string(&OwnerFile { shares: t.shares.clone() }).unwrap()).unwrap();
        assert!(UserShares::load_owner(&dir, "alice").is_err());
        assert!(UserShares::load(&dir).unwrap().shares.is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn user_shares_unsplit_legacy_file_grants_nothing() {
        let dir = temp_dir("legacy");
        let mut t = UserShares::default();
        t.add("alice", "a.md", "bob", Access::Read, 1).unwrap();
        fs::write(dir.join(LEGACY_FILE), toml::to_string(&t).unwrap()).unwrap();
        assert!(UserShares::load(&dir).is_err());
        assert!(UserShares::load_owner(&dir, "alice").is_err());
        assert!(t.save_owner(&dir, "alice").is_err(), "nothing is written while the old file is unsplit");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn user_shares_migrate_splits_and_is_idempotent() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("migrate");
        let mut t = UserShares::default();
        let a = t.add("Alice", "a.md", "bob", Access::Read, 1).unwrap();
        let b = t.add("carol", "b.md", "alice", Access::Read, 2).unwrap();
        fs::write(dir.join(LEGACY_FILE), toml::to_string(&t).unwrap()).unwrap();
        assert_eq!(migrate(&dir).unwrap(), 2);
        assert!(!dir.join(LEGACY_FILE).exists());
        let alice = UserShares::load_owner(&dir, "alice").unwrap();
        assert_eq!(alice.shares.len(), 1);
        assert_eq!(alice.shares[0].id, a, "no row lost or renamed");
        assert_eq!(UserShares::load_owner(&dir, "carol").unwrap().shares[0].id, b);
        let backup = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("user-shares.toml.migrated-")))
            .expect("renamed backup kept");
        assert_eq!(fs::metadata(&backup).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(UserShares::load(&dir).unwrap().shares.len(), 2);
        // A second run (no legacy file) changes nothing.
        assert_eq!(migrate(&dir).unwrap(), 0);
        assert_eq!(UserShares::load(&dir).unwrap().shares.len(), 2);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn user_shares_migrate_damaged_owner_file_changes_nothing() {
        let dir = temp_dir("migrate-damaged");
        let mut t = UserShares::default();
        t.add("alice", "a.md", "bob", Access::Read, 1).unwrap();
        fs::write(dir.join(LEGACY_FILE), toml::to_string(&t).unwrap()).unwrap();
        fs::create_dir_all(dir.join(DIR)).unwrap();
        fs::write(owner_file(&dir, "alice").unwrap(), "[[share]]\nid = = =\n").unwrap();
        assert!(migrate(&dir).is_err());
        assert!(dir.join(LEGACY_FILE).exists(), "the old file stays");
        assert!(fs::read_to_string(owner_file(&dir, "alice").unwrap()).unwrap().contains("= = ="));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn user_shares_duplicate_id_across_owners_is_refused_for_both() {
        let dir = temp_dir("dup-id");
        let mut a = UserShares::default();
        a.shares.push(UserShare { id: "us_same".into(), owner: "alice".into(), path: "alice/a.md".into(), grantee: "bob".into(), access: Access::Read, created_at: 1, revoked_at: None });
        let mut c = UserShares::default();
        c.shares.push(UserShare { id: "us_same".into(), owner: "carol".into(), path: "carol/a.md".into(), grantee: "bob".into(), access: Access::Read, created_at: 1, revoked_at: None });
        a.save(&dir).unwrap();
        c.save(&dir).unwrap();
        assert_eq!(UserShares::load(&dir).unwrap().shares.len(), 2, "both files load");
        assert!(drop_duplicate_ids(UserShares::load(&dir).unwrap().shares).is_empty(), "neither is used");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn user_shares_forget_user_removes_own_file_and_grants_to_them() {
        let dir = temp_dir("forget");
        let mut t = UserShares::default();
        t.add("alice", "a.md", "bob", Access::Read, 1).unwrap();
        t.add("alice", "b.md", "carol", Access::Read, 1).unwrap();
        t.add("bob", "c.md", "carol", Access::Read, 1).unwrap();
        t.save(&dir).unwrap();
        forget_user(&dir, "bob").unwrap();
        assert!(!owner_file(&dir, "bob").unwrap().exists(), "own file removed");
        let all = UserShares::load(&dir).unwrap().shares;
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].grantee, "carol");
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
