//! Encryption at rest for hook secret header values (docs/HOOKS.md, "Secrets").
//!
//! AES-256-GCM (ring, already in the tree through rustls), a random 96-bit nonce per value, and
//! associated data = owner, hook name and header name, so a value cannot be moved to another hook
//! or header and still open. Stored as `v1:<nonce b64>:<sealed b64>`.
//!
//! The key is 32 random bytes in the file named by `VAULT_SECRET_KEY_FILE` (meant to live outside
//! the data dir). Without the variable it is `<data>/keys/hooks.key`, and a warning says so. A key
//! is created only when no ciphertext exists yet. A missing or wrong key switches off only the
//! hooks that need it and leaves the ciphertext alone. Nothing here logs or returns a secret value;
//! error texts name the problem only.

use std::{
    fs,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ring::{
    aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN},
    rand::{SecureRandom, SystemRandom},
};
use serde_json::{json, Value};

use crate::hooks::{Action, Hook};

/// Environment variable naming the key file.
pub const ENV: &str = "VAULT_SECRET_KEY_FILE";
/// Prefix of every stored (sealed) value.
pub const PREFIX: &str = "v1:";

/// The key as found on disk.
pub enum Key {
    Ready(LessSafeKey),
    Missing,
    Broken,
}

/// Why a hook cannot send yet. Names of headers are not secret; values never appear here.
pub enum Status {
    Ready,
    Missing(Vec<String>),
    Locked(&'static str),
}

impl Status {
    pub fn text(&self) -> String {
        match self {
            Status::Ready => "ready".into(),
            Status::Missing(names) => format!("missing secrets: {}", names.join(", ")),
            Status::Locked(why) => format!("not sent: {why}"),
        }
    }

    pub fn json(&self) -> Value {
        match self {
            Status::Ready => json!({"state": "ready"}),
            Status::Missing(names) => json!({"state": "missing", "missing_secrets": names}),
            Status::Locked(why) => json!({"state": "locked", "reason": why}),
        }
    }
}

/// Where the key file is, and whether that is the fallback inside the data dir.
pub fn key_path(data_dir: &Path) -> (PathBuf, bool) {
    match std::env::var_os(ENV) {
        Some(p) if !p.is_empty() => (PathBuf::from(p), false),
        _ => (data_dir.join("keys").join("hooks.key"), true),
    }
}

/// Read the key file. Never creates anything.
pub fn read_key(data_dir: &Path) -> Key {
    let (path, _) = key_path(data_dir);
    match fs::read(&path) {
        Ok(b) if b.len() == 32 => match UnboundKey::new(&AES_256_GCM, &b) {
            Ok(u) => Key::Ready(LessSafeKey::new(u)),
            Err(_) => Key::Broken,
        },
        Ok(_) => Key::Broken,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Key::Missing,
        Err(_) => Key::Broken,
    }
}

/// True when any user file holds a sealed value. Conservative: a quoted `"v1:` anywhere counts.
fn ciphertext_exists(data_dir: &Path) -> bool {
    let Ok(rd) = fs::read_dir(data_dir.join(crate::hooks::DIR)) else { return false };
    rd.filter_map(|e| e.ok()).any(|e| fs::read_to_string(e.path()).is_ok_and(|t| t.contains("\"v1:")))
}

/// The key for sealing new values. Creates the key only when nothing is sealed yet.
pub fn sealing_key(data_dir: &Path) -> Result<LessSafeKey, String> {
    match read_key(data_dir) {
        Key::Ready(k) => Ok(k),
        Key::Broken => Err("the secret key file is not a 32-byte key; secrets cannot be changed".into()),
        Key::Missing if ciphertext_exists(data_dir) => {
            Err("the secret key file is missing but hook secrets are stored; restore the key (docs/HOOKS.md). No new key was made".into())
        }
        Key::Missing => {
            create_key(&key_path(data_dir).0)?;
            match read_key(data_dir) {
                Key::Ready(k) => Ok(k),
                _ => Err("the new secret key could not be read".into()),
            }
        }
    }
}

fn create_key(path: &Path) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|e| format!("secret key directory: {}", e.kind()))?;
    }
    let mut key = [0u8; 32];
    SystemRandom::new().fill(&mut key).map_err(|_| "random source failed".to_string())?;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("secret key file: {}", e.kind()))?;
    f.write_all(&key).and_then(|_| f.sync_all()).map_err(|e| format!("secret key file: {}", e.kind()))?;
    eprintln!("vault: hooks: created the secret key; keep a copy of it outside the data dir (docs/HOOKS.md)");
    Ok(())
}

fn aad(owner: &str, hook: &str, header: &str) -> Vec<u8> {
    format!("vault-hook-secret\u{0}{owner}\u{0}{hook}\u{0}{header}").into_bytes()
}

/// Seal one value, bound to its owner, hook and header name.
pub fn seal(key: &LessSafeKey, owner: &str, hook: &str, header: &str, plain: &str) -> Result<String, String> {
    let mut nonce = [0u8; NONCE_LEN];
    SystemRandom::new().fill(&mut nonce).map_err(|_| "random source failed".to_string())?;
    let mut buf = plain.as_bytes().to_vec();
    key.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(aad(owner, hook, header)), &mut buf)
        .map_err(|_| "encryption failed".to_string())?;
    Ok(format!("{PREFIX}{}:{}", B64.encode(nonce), B64.encode(buf)))
}

/// Open one stored value; `None` when it is not sealed, is damaged, or belongs to another hook.
pub fn open(key: &LessSafeKey, owner: &str, hook: &str, header: &str, stored: &str) -> Option<String> {
    let (n, c) = stored.strip_prefix(PREFIX)?.split_once(':')?;
    let nonce: [u8; NONCE_LEN] = B64.decode(n).ok()?.try_into().ok()?;
    let mut buf = B64.decode(c).ok()?;
    let plain = key.open_in_place(Nonce::assume_unique_for_key(nonce), Aad::from(aad(owner, hook, header)), &mut buf).ok()?;
    String::from_utf8(plain.to_vec()).ok()
}

/// Seal the plain values of `hook` (all of them when `all`, for values just typed in). Returns
/// whether anything was sealed. The owner and name must already be set on `hook`.
pub fn seal_hook(data_dir: &Path, hook: &mut Hook, all: bool) -> Result<bool, String> {
    let (owner, name) = (hook.owner.clone(), hook.name.clone());
    let Action::Webhook { secret_headers, .. } = &mut hook.action;
    if !all && secret_headers.values().all(|v| v.starts_with(PREFIX)) {
        return Ok(false);
    }
    if secret_headers.is_empty() {
        return Ok(false);
    }
    let key = sealing_key(data_dir)?;
    for (h, v) in secret_headers.iter_mut() {
        if all || !v.starts_with(PREFIX) {
            *v = seal(&key, &owner, &name, h, v)?;
        }
    }
    Ok(true)
}

/// Decrypt a hook's secrets for sending. A hook with a required header that has no value is
/// `Missing`; one whose values cannot be opened (no key, wrong key, plain text) is `Locked`.
pub fn open_hook(key: &Key, mut h: Hook) -> Result<Hook, Status> {
    let have: Vec<String> = match &h.action {
        Action::Webhook { secret_headers, .. } => secret_headers.keys().map(|k| k.to_ascii_lowercase()).collect(),
    };
    let missing: Vec<String> = h.required_secrets.iter().filter(|r| !have.contains(&r.to_ascii_lowercase())).cloned().collect();
    if !missing.is_empty() {
        return Err(Status::Missing(missing));
    }
    let (owner, name) = (h.owner.clone(), h.name.clone());
    let Action::Webhook { secret_headers, .. } = &mut h.action;
    for (k, v) in secret_headers.iter_mut() {
        if !v.starts_with(PREFIX) {
            return Err(Status::Locked("a secret is not encrypted (see the server log)"));
        }
        let kk = match key {
            Key::Ready(kk) => kk,
            Key::Missing => return Err(Status::Locked("the secret key file is missing")),
            Key::Broken => return Err(Status::Locked("the secret key file cannot be read")),
        };
        *v = open(kk, &owner, &name, k, v).ok_or(Status::Locked("the secret key does not match these secrets"))?;
    }
    Ok(h)
}

/// Status of a stored hook without keeping its secrets.
pub fn status_of(key: &Key, h: &Hook) -> Status {
    match open_hook(key, h.clone()) {
        Ok(_) => Status::Ready,
        Err(s) => s,
    }
}
