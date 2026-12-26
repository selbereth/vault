//! Share links: read-only access to one note or one folder subtree, without a login.
//!
//! - Records live in `<data>/shares/<user>.toml`, one file per user who made links (was one
//!   `<data>/shares.toml`, split once at startup by `migrate`). A peer user `name@host` gets the
//!   file `name~host.toml` (a port in the host is written `+`), because `@` is not allowed in a local
//!   user name. File names are lower case, so `Alice` and `alice` share one file. Every file is written
//!   by the server (atomic, mode 600, under `SHARES_LOCK`). The owner is the file's user: a row
//!   whose creator is not that user makes the file damaged.
//! - Only the sha256 of the secret is stored.
//! - Secret: `shl_` + 32 random bytes (base64url). It is shown once, at creation, as `?share=`.
//! - Creator must hold readwrite on the target through the creating token's own scope
//!   (`Store::share_target` checks read; `create` checks readwrite). Read-only principals cannot
//!   create links. At every use the link is clamped to the creator's CURRENT grants.
//! - Lifetime: no expiry unless `expires_in_days` (1 or more, no maximum) is given. `never: true`
//!   is the same as the default and cannot be combined with `expires_in_days`. Revocation is checked on every use.
//! - Only the creator (same user name) can revoke or list their links, and only through a token
//!   that covers the target (list: read; revoke: readwrite), so tokens never exceed their scope.
//! - A link token must match exactly one record. A secret found twice (in any files) is refused.
//! - A damaged file gives nothing for its owner only, and is never overwritten. While the old
//!   `shares.toml` still exists (not split yet), no link works (fail closed).
//! - Deleting a user removes their file (`forget_user`), so a new user with the same name
//!   inherits no links.

use std::{
    collections::{BTreeMap, HashMap},
    fs,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{
    config::{ct_eq, intersect, sha256_hex, Access, Config, Grant, Token},
    error::{Result, VaultError},
    store::Store,
    util::{b64url, file_stamp, now_secs, random_bytes, rfc3339, stamp_trusted, FileStamp},
};

pub const DEFAULT_DAYS: u64 = 14;
/// Most links one user may hold (active or not yet pruned), SR6 #14.
pub const MAX_SHARES_PER_USER: usize = 500;
/// Expired and revoked records are dropped this long after they ended, when a link is created.
const PRUNE_AFTER_SECS: u64 = 30 * 86_400;
/// Directory of the per-user files, under the data dir.
pub const DIR: &str = "shares";
/// The single file of earlier versions; split into `DIR` by `migrate`.
const LEGACY_FILE: &str = "shares.toml";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShareRecord {
    pub id: String,
    pub secret_sha256: String,
    pub target: String,
    pub kind: String,
    pub created_by: String,
    /// Label of the agent token that made the link. The link dies with that token. Empty on
    /// records made before X2a (those fall back to the creator's own grants).
    #[serde(default)]
    pub created_via_token: String,
    pub created_at: u64,
    /// Unix seconds; ignored when `never_expires`.
    pub expires_at: u64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub never_expires: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<u64>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Serialize, Deserialize, Default)]
struct ShareFile {
    #[serde(default)]
    shares: Vec<ShareRecord>,
}

/// File stem for one user's records: the user name, or `name~host` for a peer user `name@host`.
/// None when the name cannot be a file name.
pub fn user_file_stem(user: &str) -> Option<String> {
    // Lower case, so `Alice` and `alice` (the same user for the token checks) share one file.
    if crate::hooks::owner_ok(user) {
        return Some(user.to_ascii_lowercase());
    }
    let (name, host) = user.split_once('@')?;
    let part = |s: &str, port: bool| {
        !s.is_empty() && !s.starts_with('.') && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-') || (port && b == b':'))
    };
    // A host may carry a port (`:` becomes `+` in the file name).
    (part(name, false) && part(host, true)).then(|| format!("{}~{}", name.to_ascii_lowercase(), host.to_ascii_lowercase().replace(':', "+")))
}

/// The user a file stem belongs to (the inverse of `user_file_stem`).
pub fn user_from_stem(stem: &str) -> String {
    stem.replacen('~', "@", 1)
}

/// `<data>/shares/<user>.toml`, or None when the user has no valid file name.
pub fn user_file(data_dir: &Path, user: &str) -> Option<PathBuf> {
    user_file_stem(user).map(|s| data_dir.join(DIR).join(format!("{s}.toml")))
}

/// True while the old single file is still there (not split yet, or the split failed).
fn legacy_pending(data_dir: &Path) -> bool {
    data_dir.join(LEGACY_FILE).try_exists().unwrap_or(true)
}

type CacheEntry = (Option<FileStamp>, u64, Arc<Vec<ShareRecord>>);

/// Parsed user files, per path, valid while the file's stamp is unchanged (SR6 #2): a flood of
/// `?share=` requests no longer reads and parses the files each time.
static CACHE: Mutex<Option<HashMap<PathBuf, CacheEntry>>> = Mutex::new(None);

/// Parse one user's file (`stem` is its file stem). A missing file is empty. A row whose creator
/// does not have this stem makes the whole file damaged.
fn read_user_file(path: &Path, stem: &str) -> Result<Vec<ShareRecord>> {
    match fs::read_to_string(path) {
        Ok(text) => {
            let f: ShareFile = toml::from_str(&text).map_err(|e| {
                // The toml error quotes the offending line, which can hold a secret hash: only
                // the position is logged, and the caller gets a generic error (SR6 #14).
                let line = e.span().map(|s| text[..s.start.min(text.len())].matches('\n').count() + 1).unwrap_or(0);
                eprintln!("vault: {} is invalid near line {line}: {}", path.display(), e.message());
                VaultError::internal("share storage is unavailable")
            })?;
            if f.shares.iter().any(|s| user_file_stem(&s.created_by).as_deref() != Some(stem)) {
                eprintln!("vault: {} holds a link of another user; the file is not used", path.display());
                return Err(VaultError::internal("share storage is unavailable"));
            }
            Ok(f.shares)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e.into()),
    }
}

/// `read_user_file`, from the cache when the file has not changed.
fn cached_user_file(path: &Path, stem: &str) -> Result<Arc<Vec<ShareRecord>>> {
    let stamp = file_stamp(path);
    let now = now_secs();
    {
        let g = CACHE.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((st, at, recs)) = g.as_ref().and_then(|m| m.get(path)) {
            if stamp_trusted(*st, stamp, *at) {
                return Ok(recs.clone());
            }
        }
    }
    let recs = Arc::new(read_user_file(path, stem)?);
    let mut g = CACHE.lock().unwrap_or_else(|p| p.into_inner());
    let m = g.get_or_insert_with(HashMap::new);
    if m.len() >= 256 {
        m.clear();
    }
    m.insert(path.to_path_buf(), (stamp, now, recs.clone()));
    Ok(recs)
}

/// Records of every user, for public link lookup. While the old file is unsplit this is empty.
/// A damaged user file gives nothing for that user only (logged).
pub fn load_cached(data_dir: &Path) -> Result<Arc<Vec<ShareRecord>>> {
    if legacy_pending(data_dir) {
        eprintln!("vault: {LEGACY_FILE} is not split yet; no share link is used");
        return Ok(Arc::new(Vec::new()));
    }
    let dir = data_dir.join(DIR);
    let entries = match fs::read_dir(&dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Arc::new(Vec::new())),
        Err(e) => return Err(e.into()),
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().is_none_or(|e| e != "toml") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else { continue };
        match cached_user_file(&path, stem) {
            Ok(recs) => out.extend(recs.iter().cloned()),
            Err(_) => continue,
        }
    }
    // A record id used by more than one record (in any user's file) is refused for all of them,
    // never shadowed by the first one found.
    let mut counts: HashMap<String, usize> = HashMap::new();
    for r in &out {
        *counts.entry(r.id.clone()).or_insert(0) += 1;
    }
    out.retain(|r| {
        let dup = counts.get(&r.id).copied().unwrap_or(0) > 1;
        if dup {
            eprintln!("vault: share id {} is used by more than one link; refused", r.id);
        }
        !dup
    });
    Ok(Arc::new(out))
}

/// Every record of every user, as a copy (see `load_cached`).
pub fn load(data_dir: &Path) -> Result<Vec<ShareRecord>> {
    Ok(load_cached(data_dir)?.as_ref().clone())
}

/// The records of one user. Fails when the old file is unsplit or this user's file is damaged.
fn load_user(data_dir: &Path, user: &str) -> Result<Vec<ShareRecord>> {
    if legacy_pending(data_dir) {
        return Err(VaultError::internal("share storage is unavailable"));
    }
    let path = user_file(data_dir, user).ok_or_else(|| VaultError::internal("share storage is unavailable"))?;
    let stem = user_file_stem(user).ok_or_else(|| VaultError::internal("share storage is unavailable"))?;
    read_user_file(&path, &stem)
}

/// Held across every read-modify-write of a user file, so a concurrent create and revoke
/// cannot overwrite each other (a lost revoke would leave a link alive).
static SHARES_LOCK: Mutex<()> = Mutex::new(());
static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Atomic write of a 0600 file: temp file, fsync, rename. The directory is created 0700.
pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let dir = path.parent().unwrap_or(Path::new("."));
    fs::create_dir_all(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("shares");
    // Unique temp name, so two writers (even without the lock) never share a temp file.
    let tmp = dir.join(format!(".{name}.{}.{}.tmp", std::process::id(), TMP_COUNTER.fetch_add(1, Ordering::Relaxed)));
    let result = (|| -> std::io::Result<()> {
        let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)?;
        fs::File::open(dir)?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Write one user's records without any legacy check (used by the split too). No records: the
/// file is removed.
fn write_user(data_dir: &Path, user: &str, shares: &[ShareRecord]) -> Result<()> {
    let stem = user_file_stem(user).ok_or_else(|| VaultError::internal("share storage is unavailable"))?;
    write_stem(data_dir, &stem, shares)
}

/// Write the records of the file with this stem (see `write_user`).
fn write_stem(data_dir: &Path, stem: &str, shares: &[ShareRecord]) -> Result<()> {
    let path = data_dir.join(DIR).join(format!("{stem}.toml"));
    if shares.iter().any(|s| user_file_stem(&s.created_by).as_deref() != Some(stem)) {
        return Err(VaultError::internal("share storage is unavailable"));
    }
    if shares.is_empty() {
        return match fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(storage_err(&path, e)),
            _ => Ok(()),
        };
    }
    let text = toml::to_string(&ShareFile { shares: shares.to_vec() }).map_err(|e| VaultError::internal(format!("serialize shares: {e}")))?;
    write_private(&path, text.as_bytes()).map_err(|e| storage_err(&path, e))
}

fn save_user(data_dir: &Path, user: &str, shares: &[ShareRecord]) -> Result<()> {
    if legacy_pending(data_dir) {
        return Err(VaultError::internal("share storage is unavailable"));
    }
    write_user(data_dir, user, shares)
}

fn storage_err(path: &Path, e: impl std::fmt::Display) -> VaultError {
    eprintln!("vault: shares {}: {e}", path.display());
    VaultError::internal("share storage is unavailable")
}

/// Split `<data>/shares.toml` into `shares/<user>.toml`, once. Every record is kept: the file is
/// renamed to `shares.toml.migrated-<unix time>`, never deleted. Any problem stops the split before
/// a file is written, so the old file stays as it was and no link is used (fail closed). A record
/// already in a user's file with the same values is skipped, so running this again is harmless.
/// Returns the number of records written. Takes `SHARES_LOCK` itself.
pub fn migrate(data_dir: &Path) -> std::result::Result<usize, String> {
    let legacy = data_dir.join(LEGACY_FILE);
    let text = match fs::read_to_string(&legacy) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(format!("{LEGACY_FILE}: {e}")),
    };
    let old: ShareFile = toml::from_str(&text).map_err(|e| format!("{LEGACY_FILE}: {e}; nothing was changed"))?;
    let _guard = SHARES_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    // Grouped by file stem, so `Alice` and `alice` (one file) cannot overwrite each other.
    let mut groups: BTreeMap<String, Vec<ShareRecord>> = BTreeMap::new();
    for rec in old.shares {
        let Some(stem) = user_file_stem(&rec.created_by) else {
            return Err(format!("{LEGACY_FILE}: link '{}' has an owner that is not a valid user name; nothing was changed", rec.id));
        };
        groups.entry(stem).or_default().push(rec);
    }
    // Check every write before making any.
    let mut out: Vec<(String, Vec<ShareRecord>)> = Vec::new();
    let mut moved = 0;
    for (stem, recs) in groups {
        let path = data_dir.join(DIR).join(format!("{stem}.toml"));
        let mut have = read_user_file(&path, &stem).map_err(|_| format!("{}: damaged; nothing was changed", path.display()))?;
        for rec in recs {
            match have.iter().find(|h| h.id == rec.id) {
                Some(h) if *h == rec => {}
                Some(_) => return Err(format!("{LEGACY_FILE}: link '{}' is already in {} with other values; nothing was changed", rec.id, path.display())),
                None => {
                    have.push(rec);
                    moved += 1;
                }
            }
        }
        out.push((stem, have));
    }
    for (stem, recs) in &out {
        write_stem(data_dir, stem, recs).map_err(|e| format!("writing the links of '{stem}': {}", e.message))?;
    }
    let now = now_secs();
    let backup = data_dir.join(format!("{LEGACY_FILE}.migrated-{now}"));
    fs::rename(&legacy, &backup).map_err(|e| format!("renaming {LEGACY_FILE}: {e}"))?;
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&backup, fs::Permissions::from_mode(0o600)).map_err(|e| format!("backup {}: {e}", backup.display()))?;
    }
    Ok(moved)
}

/// Remove everything kept for a deleted user (names can be reused): their own file, and their
/// links in the old file if it is still there. Caller holds `access.lock`.
pub fn forget_user(data_dir: &Path, user: &str) -> Result<()> {
    let _guard = SHARES_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(path) = user_file(data_dir, user) {
        match fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(storage_err(&path, e)),
            _ => {}
        }
    }
    let legacy = data_dir.join(LEGACY_FILE);
    let text = match fs::read_to_string(&legacy) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(storage_err(&legacy, e)),
    };
    let mut old: ShareFile = toml::from_str(&text).map_err(|e| storage_err(&legacy, e))?;
    let before = old.shares.len();
    old.shares.retain(|s| !s.created_by.eq_ignore_ascii_case(user));
    if old.shares.len() != before {
        let out = toml::to_string(&old).map_err(|e| storage_err(&legacy, e))?;
        write_private(&legacy, out.as_bytes()).map_err(|e| storage_err(&legacy, e))?;
    }
    Ok(())
}

/// The record for a presented secret, if it exists and is neither revoked nor expired. A secret
/// that matches more than one record is refused (no file may shadow another).
pub fn find_active(shares: &[ShareRecord], secret: &str, now: u64) -> Option<ShareRecord> {
    let h = sha256_hex(secret.as_bytes());
    let mut found = Vec::new();
    for s in shares {
        if ct_eq(s.secret_sha256.as_bytes(), h.as_bytes()) {
            found.push(s);
        }
    }
    if found.len() != 1 {
        if found.len() > 1 {
            eprintln!("vault: a share secret matches {} links; refused", found.len());
        }
        return None;
    }
    let s = found[0];
    (s.revoked_at.is_none() && (s.never_expires || now < s.expires_at)).then(|| s.clone())
}

/// Principal used when someone opens a share link: read on the target, but only as far as the
/// creator may read it NOW. The creator's current grants (clamped by the creating token's own
/// grants when the link records one) are intersected with the target on every use. `None`
/// means the link is dead: creator removed, creating token removed or moved to another user,
/// or the creator no longer has read access to the target. This holds for never-expiring links
/// as well, because nothing here looks at the expiry.
pub fn principal(rec: &ShareRecord, cfg: &Config) -> Option<Token> {
    let user = cfg.user(&rec.created_by).filter(|u| u.is_active())?;
    // A link made from a web session records `session:<user>`; it has no stored token, so it
    // resolves through the creator user like the empty label (who must still be active).
    let base = if rec.created_via_token.is_empty() || rec.created_via_token.starts_with("session:") {
        user.grants.clone()
    } else {
        let t = cfg
            .tokens
            .iter()
            .find(|t| t.label == rec.created_via_token && t.user == rec.created_by)?;
        crate::config::token_effective_grants(&t.grants, &user.grants)
    };
    let target = [Grant { folder: rec.target.clone(), access: Access::Read }];
    let grants: Vec<Grant> = intersect(&target, &base);
    if grants.is_empty() {
        return None;
    }
    Some(Token {
        label: format!("share:{}", rec.id),
        user: rec.created_by.clone(),
        sha256: String::new(),
        grants,
        private: crate::config::Private::for_user(cfg, &rec.created_by),
    })
}

/// True when some grant gives readwrite on the whole target.
fn can_share(token: &Token, target: &str) -> bool {
    token
        .grants
        .iter()
        .any(|g| g.access == Access::ReadWrite && crate::paths::covers(&g.folder, target))
}

pub fn create(store: &Store, token: &Token, path: &str, days: Option<u64>, never: bool) -> Result<Value> {
    // Read-only principals (including share links themselves) never create links.
    if !token.grants.iter().any(|g| g.access == Access::ReadWrite) {
        return Err(VaultError::forbidden(
            "read-only principals cannot create share links (no readwrite grant)",
        ));
    }
    if never && days.is_some() {
        return Err(VaultError::bad_request("give either expires_in_days or never=true, not both"));
    }
    if days == Some(0) {
        return Err(VaultError::bad_request("expires_in_days must be 1 or more"));
    }
    // No expiry argument means the link never expires.
    let never = never || days.is_none();
    let days = days.unwrap_or(0);
    let (target, kind) = store.share_target(token, path)?;
    // The creator must hold readwrite on the target through THIS token's scope, so a token
    // that is read-only for a folder cannot mint a public link to it.
    if !can_share(token, &target) {
        return Err(VaultError::forbidden(format!(
            "creating a share link for '{target}' needs a readwrite grant covering it"
        )));
    }
    let now = now_secs();
    let secret = format!("shl_{}", b64url(&random_bytes::<32>()));
    let id = format!("shl_{}", b64url(&random_bytes::<8>()));
    let rec = ShareRecord {
        id: id.clone(),
        secret_sha256: sha256_hex(secret.as_bytes()),
        target: target.clone(),
        kind: kind.to_string(),
        created_by: token.user.clone(),
        created_via_token: token.label.clone(),
        created_at: now,
        expires_at: if never { 0 } else { now.saturating_add(days.saturating_mul(86_400)) },
        never_expires: never,
        revoked_at: None,
    };
    {
        let _guard = SHARES_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        // Only the creator's own file is read and written: a damaged file refuses here, never
        // gets overwritten.
        let mut mine = load_user(store.data_dir(), &token.user)?;
        // Old dead records go first, so the cap counts only what still matters.
        mine.retain(|s| {
            let ended = if let Some(r) = s.revoked_at {
                Some(r)
            } else if !s.never_expires {
                Some(s.expires_at)
            } else {
                None
            };
            ended.is_none_or(|e| now < e.saturating_add(PRUNE_AFTER_SECS))
        });
        if mine.len() >= MAX_SHARES_PER_USER {
            return Err(VaultError::too_large(format!(
                "share link limit reached ({MAX_SHARES_PER_USER} per user): revoke links you no longer need"
            )));
        }
        mine.push(rec.clone());
        save_user(store.data_dir(), &token.user, &mine)?;
    }
    Ok(json!({
        "id": id,
        "target": target,
        "kind": kind,
        "url": format!("/view/{}?share={secret}", crate::render::encode_path(&target)),
        "expires_at": if never { Value::Null } else { json!(rfc3339(rec.expires_at)) },
        "never_expires": never,
        "created_by": token.user,
    }))
}

pub fn revoke(store: &Store, token: &Token, id: &str) -> Result<Value> {
    let _guard = SHARES_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let mut mine = load_user(store.data_dir(), &token.user)?;
    let rec = mine
        .iter_mut()
        .find(|s| s.id == id)
        .ok_or_else(|| VaultError::not_found(format!("no share '{id}'")))?;
    // Only the creator (name compared case-insensitively) may revoke, AND the token must still
    // cover the target (SR6 #4): a narrowed token cannot cut off links outside its scope. A full
    // login cannot be told apart from a token here, so the scope check always applies. The
    // refusal looks like an unknown id.
    if !rec.created_by.eq_ignore_ascii_case(&token.user) || !can_share(token, &rec.target) {
        return Err(VaultError::not_found(format!("no share '{id}'")));
    }
    if rec.revoked_at.is_none() {
        rec.revoked_at = Some(now_secs());
    }
    let out = json!({ "id": id, "target": rec.target, "revoked": true });
    save_user(store.data_dir(), &token.user, &mine)?;
    Ok(out)
}

pub fn list(store: &Store, token: &Token) -> Result<Value> {
    let now = now_secs();
    let rows: Vec<Value> = load_user(store.data_dir(), &token.user)?
        .into_iter()
        .filter(|s| s.created_by.eq_ignore_ascii_case(&token.user) && crate::store::access_for(token, &s.target).is_some())
        .map(|s| {
            let state = if s.revoked_at.is_some() {
                "revoked"
            } else if !s.never_expires && now >= s.expires_at {
                "expired"
            } else {
                "active"
            };
            json!({
                "id": s.id,
                "target": s.target,
                "kind": s.kind,
                "state": state,
                "created_at": rfc3339(s.created_at),
                "expires_at": if s.never_expires { Value::Null } else { json!(rfc3339(s.expires_at)) },
                "never_expires": s.never_expires,
            })
        })
        .collect();
    Ok(json!({ "shares": rows }))
}
