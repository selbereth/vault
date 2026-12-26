//! Users' own note rules (docs/USER-NOTE-SCHEMAS.md). Each user may set `[[note_schema]]`-style rules
//! for folders inside their own home. One file per user: `<data>/schemas/<user>.toml`, written by the
//! server (atomic, mode 600, under a lock). The owner is the file's user, so nobody can set rules for
//! another user, and a rule outside the owner's home is refused.
//!
//! A user rule only ever adds requirements. It applies on top of the server rules in `vault.toml`,
//! which stay as they are: a field or stamp the server already defines is left to the server (the
//! user's definition of that name is ignored), so a user rule can never loosen or override one.
//! `status::check_layered` runs both. A file that cannot be read refuses writes into that home (until
//! the owner removes it, see `schema_ops::remove`); a file made for an earlier user of the same name
//! is ignored, as hook files are.
use std::{
    collections::HashSet,
    fs, io,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};

use crate::{
    config::{self, Config, NoteSchema, SchemaField},
    error::{Result, VaultError},
    paths,
};

/// Directory under the data dir.
pub const DIR: &str = "schemas";
/// Caps for non-server rules (per user).
pub const MAX_RULES_PER_USER: usize = 20;
pub const MAX_FIELDS_PER_RULE: usize = 20;

static WRITE: Mutex<()> = Mutex::new(());

/// `<data>/schemas/<user>.toml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserFile {
    /// The user's `created_at` when this file was written (see the module docs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_created_at: Option<u64>,
    #[serde(default, rename = "note_schema", skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<UserRule>,
}

/// One rule, as stored. Same fields as a server `[[note_schema]]`, minus `enforce` (a user rule
/// always enforces; a user cannot switch rules off).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserRule {
    pub folder: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stamp_author: Option<String>,
    #[serde(default, rename = "field", skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<SchemaField>,
}

/// Path of one user's file.
pub fn user_file(data_dir: &Path, owner: &str) -> PathBuf {
    data_dir.join(DIR).join(format!("{owner}.toml"))
}

/// What is stored for one owner, as the owner's tools and the write path see it.
pub enum Stored {
    /// No file.
    Missing,
    /// A file made for an earlier user of the same name, or for a user who no longer exists: ignored.
    Stale,
    /// Readable rules that apply to this user.
    Rules(UserFile),
    /// The file exists but does not parse.
    Unreadable,
}

/// Read one owner's file and say whether it applies to the user (created_at must match).
pub fn stored(data_dir: &Path, owner: &str, created_at: Option<u64>) -> Stored {
    let path = user_file(data_dir, owner);
    if !path.exists() {
        return Stored::Missing;
    }
    match read_file(&path) {
        Err(_) => Stored::Unreadable,
        Ok(f) if f.user_created_at != created_at => Stored::Stale,
        Ok(f) => Stored::Rules(f),
    }
}

/// Parse one user file. A missing file is empty.
fn read_file(path: &Path) -> std::result::Result<UserFile, String> {
    match fs::read_to_string(path) {
        Ok(t) => toml::from_str(&t).map_err(|e| format!("{}: {e}", path.display())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(UserFile::default()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// Write a user file atomically (temp file, mode 600, rename). No rules: the file is removed.
fn write_file(path: &Path, file: &UserFile) -> io::Result<()> {
    if file.rules.is_empty() {
        return match fs::remove_file(path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        };
    }
    let dir = path.parent().unwrap_or(Path::new("."));
    fs::create_dir_all(dir)?;
    let text = toml::to_string_pretty(file).map_err(io::Error::other)?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("schemas");
    let tmp = dir.join(format!(".{name}.tmp-{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    {
        let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)
}

/// Read-modify-write one owner's file under the lock. A file that is stale (made for an earlier
/// user of the name) starts empty; an unreadable one refuses the change (see `set_aside`).
pub fn update<T>(data_dir: &Path, owner: &str, created_at: Option<u64>, f: impl FnOnce(&mut UserFile) -> Result<T>) -> Result<T> {
    let _guard = WRITE.lock().unwrap_or_else(|e| e.into_inner());
    let path = user_file(data_dir, owner);
    let mut file = match stored(data_dir, owner, created_at) {
        Stored::Unreadable => return Err(unreadable_for_owner()),
        Stored::Rules(f) => f,
        Stored::Missing | Stored::Stale => UserFile::default(),
    };
    let out = f(&mut file)?;
    file.user_created_at = created_at;
    write_file(&path, &file).map_err(|e| VaultError::internal(format!("saving note rules: {e}")))?;
    Ok(out)
}

/// Move an unreadable file aside (kept, not deleted) so the owner can set rules again.
/// Returns the new name.
pub fn set_aside(data_dir: &Path, owner: &str) -> Result<String> {
    let _guard = WRITE.lock().unwrap_or_else(|e| e.into_inner());
    let path = user_file(data_dir, owner);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let name = format!("{owner}.toml.unreadable-{now}");
    fs::rename(&path, path.with_file_name(&name)).map_err(|e| VaultError::internal(format!("moving note rules aside: {e}")))?;
    Ok(name)
}

/// The message to the owner (and to writers) when the owner's file cannot be read. No path, no
/// parser text: the owner fixes or removes the file with `remove_note_schema`.
pub fn unreadable_for_owner() -> VaultError {
    VaultError::bad_request(
        "your note rules file cannot be read, so changes to your home are refused; remove_note_schema (any folder) moves it aside, then set the rules again",
    )
}

/// Checks a rule for `owner`: the folder is inside the owner's home, the names are valid, caps.
/// Returns the rule with its folder normalized.
pub fn validate(owner: &str, rule: &UserRule) -> Result<UserRule> {
    let folder = paths::normalize(&rule.folder)?;
    if folder.is_empty() || !paths::covers(owner, &folder) {
        return Err(VaultError::bad_request(format!("a rule must be for a folder inside your home, '{owner}/'")));
    }
    if rule.fields.len() > MAX_FIELDS_PER_RULE {
        return Err(VaultError::bad_request(format!("a rule can have at most {MAX_FIELDS_PER_RULE} fields")));
    }
    let mut list = vec![NoteSchema {
        folder: folder.clone(),
        enforce: true,
        stamp_author: rule.stamp_author.clone(),
        fields: rule.fields.clone(),
    }];
    config::validate_schemas(&mut list).map_err(VaultError::bad_request)?;
    Ok(UserRule { folder, stamp_author: rule.stamp_author.clone(), fields: rule.fields.clone() })
}

/// The owner's rule that applies to `path` (longest folder), as a schema the check can run.
/// `Ok(None)`: no rule, no file, a stale file, or a user who does not exist. `Err`: the owner's
/// file cannot be read, so writes into that home are refused.
pub fn rule_for(data_dir: &Path, cfg: &Config, path: &str) -> Result<Option<(String, NoteSchema)>> {
    let Some((owner, _)) = path.split_once('/') else { return Ok(None) };
    let Some(user) = cfg.user(owner) else { return Ok(None) };
    if !crate::hooks::owner_ok(owner) {
        return Ok(None);
    }
    let file = match stored(data_dir, owner, user.created_at) {
        Stored::Missing | Stored::Stale => return Ok(None),
        Stored::Unreadable => return Err(unreadable_for_owner()),
        Stored::Rules(f) => f,
    };
    // A rule outside the owner's home (only possible by hand-editing the file) never applies.
    let Some(rule) = file.rules.into_iter().filter(|r| paths::covers(owner, &r.folder) && paths::covers(&r.folder, path)).max_by_key(|r| r.folder.len()) else {
        return Ok(None);
    };
    Ok(Some((
        owner.to_string(),
        NoteSchema { folder: rule.folder, enforce: true, stamp_author: rule.stamp_author, fields: rule.fields },
    )))
}

/// Drops the names the server already enforces for the same path: a user rule cannot redefine a
/// stamp or field that the server rule defines (the server wins). A server rule that is switched
/// off defines nothing.
pub fn without_server_names(mut rule: NoteSchema, server: Option<&NoteSchema>) -> NoteSchema {
    let Some(s) = server.filter(|s| s.enforce) else { return rule };
    let taken: HashSet<&str> = s.stamp_author.iter().map(String::as_str).chain(s.fields.iter().map(|f| f.name.as_str())).collect();
    rule.stamp_author = rule.stamp_author.filter(|a| !taken.contains(a.as_str()));
    rule.fields.retain(|f| !taken.contains(f.name.as_str()));
    rule
}

/// For a writer who is not the owner: the owner's rule failed. Names the field, nothing else (no
/// option lists, no defaults, no rule text).
pub fn redact(e: VaultError, folder: &str) -> VaultError {
    let field = e.details.as_ref().and_then(|d| d.get("field")).and_then(|f| f.as_str()).unwrap_or("").to_string();
    let reason = if field.is_empty() {
        "the rules its owner set for this folder are not met".to_string()
    } else {
        format!("field '{field}' does not meet the rules its owner set for this folder")
    };
    VaultError::bad_request(format!("note in '{folder}' is not valid: {reason}"))
        .with_details(serde_json::json!({ "status": "invalid", "reason": reason, "field": field }))
}
