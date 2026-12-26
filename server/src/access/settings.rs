//! Per-user access settings, one server-written file per user (the layout of the hooks, see
//! `hooks::user_file`):
//!
//! - `access/policy/<user>.toml`: the user's rules for incoming requests (`UserPolicy`). Was one
//!   `access/policy.toml` with a section per user.
//! - `access/trust/<user>.json`: the senders whose offers the user accepts without asking, a JSON
//!   list of `name@host`. Was one `access/offer-trust.json`.
//!
//! Every write is atomic (temp file 0600, fsync, rename) and is made by a caller that holds
//! `access.lock`. A damaged file is an error for that user only; callers fail closed. A file that
//! still exists in the old layout (`access/policy.toml` not yet split) makes every user's policy
//! unreadable, so nothing is admitted by a policy that was not read. Deleting a user removes
//! their file, so a new user with the same name inherits nothing.

use std::{
    collections::{BTreeMap, HashMap},
    fs,
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
};

use crate::{
    access::inbound::UserPolicy,
    error::{Result, VaultError},
    util,
};

/// Directory of the per-user policy files, under `<data>/access/`.
pub const POLICY_DIR: &str = "policy";
/// Directory of the per-user trust files, under `<data>/access/`.
pub const TRUST_DIR: &str = "trust";
/// The single file of earlier versions; split into `POLICY_DIR` by `migrate`.
const LEGACY_POLICY: &str = "policy.toml";
/// The trust file of earlier versions; split into `TRUST_DIR` by `migrate`.
const LEGACY_TRUST: &str = "offer-trust.json";

fn storage_err(path: &Path, e: impl std::fmt::Display) -> VaultError {
    eprintln!("vault: access settings {}: {e}", path.display());
    VaultError::internal("storage error")
}

/// A user name that is safe as a file name (no path parts, not hidden).
fn user_ok(user: &str) -> bool {
    crate::hooks::owner_ok(user)
}

/// Path of one user's policy file.
pub fn policy_path(data_dir: &Path, user: &str) -> std::path::PathBuf {
    data_dir.join("access").join(POLICY_DIR).join(format!("{user}.toml"))
}

/// True while the old single file is still there (it was not split yet, or the split failed).
fn legacy_pending(data_dir: &Path) -> bool {
    data_dir.join("access").join(LEGACY_POLICY).try_exists().unwrap_or(true)
}

/// The policy of `user`. A missing file is the default; a damaged file, or an old-layout file that
/// was not split yet, is an error (callers treat it as "do not deliver").
pub fn load_policy(data_dir: &Path, user: &str) -> Result<UserPolicy> {
    if legacy_pending(data_dir) {
        eprintln!("vault: access/{LEGACY_POLICY} is not split yet; per-user policies are not read");
        return Err(VaultError::internal("storage error"));
    }
    if !user_ok(user) {
        return Ok(UserPolicy::default());
    }
    let path = policy_path(data_dir, user);
    match fs::read_to_string(&path) {
        Ok(t) => toml::from_str(&t).map_err(|e| storage_err(&path, e)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(UserPolicy::default()),
        Err(e) => Err(storage_err(&path, e)),
    }
}

/// Write `user`'s policy. The default is stored as no file at all. A damaged file is an error and
/// is left as it is. The caller holds `access.lock`.
pub fn save_policy(data_dir: &Path, user: &str, policy: &UserPolicy) -> Result<()> {
    if legacy_pending(data_dir) || !user_ok(user) {
        return Err(VaultError::internal("storage error"));
    }
    // A damaged file is refused, not replaced: read it first.
    load_policy(data_dir, user)?;
    let path = policy_path(data_dir, user);
    if *policy == UserPolicy::default() {
        return match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(storage_err(&path, e)),
        };
    }
    let text = toml::to_string(policy).map_err(|e| storage_err(&path, e))?;
    write_private(&path, text.as_bytes())
}

/// Atomic write of a 0600 file in a 0700 directory: temp file, fsync, rename, directory fsync.
fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let Some(dir) = path.parent() else { return Err(storage_err(path, "no directory")) };
    (|| -> std::io::Result<()> {
        fs::create_dir_all(dir)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
    })()
    .map_err(|e| storage_err(dir, e))?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("settings");
    let tmp = dir.join(format!(".{name}.{}.tmp", util::b64url(&util::random_bytes::<6>())));
    let result = (|| -> std::io::Result<()> {
        let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)?;
        fs::File::open(dir)?.sync_all()
    })();
    if let Err(e) = result {
        let _ = fs::remove_file(&tmp);
        return Err(storage_err(path, e));
    }
    Ok(())
}

/// Remove everything kept for a deleted user (names can be reused): policy and trust. The old
/// files, if they still exist, lose the user's entries too. Caller holds `access.lock`.
pub fn forget_user(data_dir: &Path, user: &str) -> Result<()> {
    if user_ok(user) {
        for path in [policy_path(data_dir, user), trust_path(data_dir, user)] {
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(storage_err(&path, e)),
            }
        }
    }
    forget_legacy_trust(data_dir, user)?;
    let legacy = data_dir.join("access").join(LEGACY_POLICY);
    let text = match fs::read_to_string(&legacy) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(storage_err(&legacy, e)),
    };
    let mut table: toml::Table = text.parse().map_err(|e| storage_err(&legacy, e))?;
    if table.remove(user).is_some() {
        let out = toml::to_string(&table).map_err(|e| storage_err(&legacy, e))?;
        write_private(&legacy, out.as_bytes())?;
    }
    Ok(())
}

/// Split `access/policy.toml` and `access/offer-trust.json` into the per-user files, once. Every section is kept: the old file
/// is renamed to `policy.toml.migrated-<unix time>`, never deleted. Any problem stops the split
/// before a file is written, so the old file stays as it was and every policy stays unreadable
/// (fail closed). A user whose file already holds the same policy (an earlier run stopped after
/// writing) is not written again, so running this twice is harmless. Returns the number of
/// policies and senders written. Takes `access.lock` itself.
pub fn migrate(data_dir: &Path) -> std::result::Result<usize, String> {
    let store = crate::access::AccessStore::open(data_dir).map_err(|e| e.message)?;
    let _g = store.lock().map_err(|e| e.message)?;
    Ok(migrate_policy(data_dir)? + migrate_trust(data_dir)?)
}

fn migrate_policy(data_dir: &Path) -> std::result::Result<usize, String> {
    let legacy = data_dir.join("access").join(LEGACY_POLICY);
    let text = match fs::read_to_string(&legacy) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(format!("{LEGACY_POLICY}: {e}")),
    };
    let all: HashMap<String, UserPolicy> = toml::from_str(&text).map_err(|e| format!("{LEGACY_POLICY}: {e}"))?;
    let mut todo: Vec<(String, UserPolicy)> = Vec::new();
    for (user, policy) in all {
        let abort = |m: &str| format!("{LEGACY_POLICY}: section '{user}': {m}; nothing was changed");
        if !user_ok(&user) {
            return Err(abort("the name is not a valid user name"));
        }
        if policy == UserPolicy::default() {
            continue;
        }
        let path = policy_path(data_dir, &user);
        match fs::read_to_string(&path) {
            Ok(t) => {
                let have: UserPolicy = toml::from_str(&t).map_err(|e| abort(&format!("the user's file is damaged: {e}")))?;
                if have != policy {
                    return Err(abort("the user's file already exists and differs"));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => todo.push((user, policy)),
            Err(e) => return Err(abort(&format!("the user's file cannot be read: {e}"))),
        }
    }
    let mut moved = 0;
    for (user, policy) in &todo {
        let text = toml::to_string(policy).map_err(|e| format!("{LEGACY_POLICY}: {e}"))?;
        write_private(&policy_path(data_dir, user), text.as_bytes()).map_err(|e| format!("writing the policy of '{user}': {}", e.message))?;
        moved += 1;
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    fs::rename(&legacy, data_dir.join("access").join(format!("{LEGACY_POLICY}.migrated-{now}"))).map_err(|e| format!("renaming {LEGACY_POLICY}: {e}"))?;
    Ok(moved)
}

// ---- trust: senders whose offers a user accepts without asking -----------------------------------

/// True while the old trust file is still there (not split yet, or the split failed).
fn legacy_trust_pending(data_dir: &Path) -> bool {
    data_dir.join("access").join(LEGACY_TRUST).try_exists().unwrap_or(true)
}

/// Path of one user's trust file.
pub fn trust_path(data_dir: &Path, user: &str) -> std::path::PathBuf {
    data_dir.join("access").join(TRUST_DIR).join(format!("{user}.json"))
}

/// The senders (`name@host`) whose offers `user` accepts without asking. A missing file is empty;
/// a damaged file, or an old-layout file not split yet, is an error (callers treat the sender as
/// not trusted).
pub fn load_trust(data_dir: &Path, user: &str) -> Result<Vec<String>> {
    if legacy_trust_pending(data_dir) {
        eprintln!("vault: access/{LEGACY_TRUST} is not split yet; per-user trust is not read");
        return Err(VaultError::internal("storage error"));
    }
    if !user_ok(user) {
        return Ok(Vec::new());
    }
    let path = trust_path(data_dir, user);
    match fs::read_to_string(&path) {
        Ok(t) => serde_json::from_str(&t).map_err(|e| storage_err(&path, e)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(storage_err(&path, e)),
    }
}

/// Write `user`'s trusted senders. An empty list is stored as no file. A damaged file is refused,
/// not replaced. The caller holds `access.lock`.
pub fn save_trust(data_dir: &Path, user: &str, senders: &[String]) -> Result<()> {
    if legacy_trust_pending(data_dir) || !user_ok(user) {
        return Err(VaultError::internal("storage error"));
    }
    load_trust(data_dir, user)?;
    let path = trust_path(data_dir, user);
    if senders.is_empty() {
        return match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(storage_err(&path, e)),
        };
    }
    let text = serde_json::to_vec_pretty(senders).map_err(|e| storage_err(&path, e))?;
    write_private(&path, &text)
}

/// Hosts of every sender that any user trusts, for `prune_introduced` (a host with a trusted
/// sender is kept). A damaged file is logged and skipped; the old file, while it exists, counts.
pub fn trust_hosts(data_dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut add = |f: &str| {
        if let Some((_, h)) = f.rsplit_once('@') {
            out.push(h.to_string());
        }
    };
    if let Ok(entries) = fs::read_dir(data_dir.join("access").join(TRUST_DIR)) {
        for e in entries.flatten() {
            let path = e.path();
            if path.extension().is_none_or(|x| x != "json") {
                continue;
            }
            match fs::read_to_string(&path).map_err(|e| e.to_string()).and_then(|t| serde_json::from_str::<Vec<String>>(&t).map_err(|e| e.to_string())) {
                Ok(list) => list.iter().for_each(|f| add(f)),
                Err(e) => eprintln!("vault: access trust {}: {e}", path.display()),
            }
        }
    }
    if legacy_trust_pending(data_dir) {
        if let Some(legacy) = read_legacy_trust(data_dir).ok() {
            legacy.values().flatten().for_each(|f| add(f));
        }
    }
    out
}

/// The old trust file: `{"entries": [[user, sender], ...]}`, grouped by user.
fn read_legacy_trust(data_dir: &Path) -> std::result::Result<BTreeMap<String, Vec<String>>, String> {
    #[derive(serde::Deserialize, Default)]
    struct Old {
        #[serde(default)]
        entries: Vec<(String, String)>,
    }
    let path = data_dir.join("access").join(LEGACY_TRUST);
    let text = match fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => return Err(format!("{LEGACY_TRUST}: {e}")),
    };
    let old: Old = if text.trim().is_empty() { Old::default() } else { serde_json::from_str(&text).map_err(|e| format!("{LEGACY_TRUST}: {e}"))? };
    let mut by_user: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (user, from) in old.entries {
        let list = by_user.entry(user).or_default();
        if !list.contains(&from) {
            list.push(from);
        }
    }
    Ok(by_user)
}

/// Drop `user`'s entries from the old trust file, while it still exists.
fn forget_legacy_trust(data_dir: &Path, user: &str) -> Result<()> {
    let path = data_dir.join("access").join(LEGACY_TRUST);
    if !legacy_trust_pending(data_dir) {
        return Ok(());
    }
    let mut by_user = read_legacy_trust(data_dir).map_err(|e| storage_err(&path, e))?;
    if by_user.remove(user).is_none() {
        return Ok(());
    }
    let entries: Vec<(String, String)> = by_user.into_iter().flat_map(|(u, list)| list.into_iter().map(move |f| (u.clone(), f))).collect();
    let text = serde_json::to_vec_pretty(&serde_json::json!({ "entries": entries })).map_err(|e| storage_err(&path, e))?;
    write_private(&path, &text)
}

/// Split the old trust file into the per-user files. Same rules as `migrate_policy`: all or
/// nothing, the old file is renamed (never deleted), a user file that already holds the same list
/// is left alone. Returns the number of users written.
fn migrate_trust(data_dir: &Path) -> std::result::Result<usize, String> {
    let legacy = data_dir.join("access").join(LEGACY_TRUST);
    if !legacy.exists() {
        return Ok(0);
    }
    let by_user = read_legacy_trust(data_dir)?;
    let mut todo: Vec<(String, Vec<String>)> = Vec::new();
    for (user, list) in by_user {
        let abort = |m: &str| format!("{LEGACY_TRUST}: user '{user}': {m}; nothing was changed");
        if !user_ok(&user) {
            return Err(abort("the name is not a valid user name"));
        }
        if list.iter().any(|f| f.trim().is_empty()) {
            return Err(abort("an empty sender"));
        }
        let path = trust_path(data_dir, &user);
        match fs::read_to_string(&path) {
            Ok(t) => {
                let have: Vec<String> = serde_json::from_str(&t).map_err(|e| abort(&format!("the user's file is damaged: {e}")))?;
                if have != list {
                    return Err(abort("the user's file already exists and differs"));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => todo.push((user, list)),
            Err(e) => return Err(abort(&format!("the user's file cannot be read: {e}"))),
        }
    }
    let mut moved = 0;
    for (user, list) in &todo {
        let text = serde_json::to_vec_pretty(list).map_err(|e| format!("{LEGACY_TRUST}: {e}"))?;
        write_private(&trust_path(data_dir, user), &text).map_err(|e| format!("writing the trust of '{user}': {}", e.message))?;
        moved += 1;
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    fs::rename(&legacy, data_dir.join("access").join(format!("{LEGACY_TRUST}.migrated-{now}"))).map_err(|e| format!("renaming {LEGACY_TRUST}: {e}"))?;
    Ok(moved)
}
