//! Change hooks (docs/HOOKS.md). Every user has their own file, `<data>/hooks/<user>.toml`, that
//! lists the hooks they set. The owner is the file's user; a hook only ever learns of notes that
//! owner can read (private homes and shares included). The store reports every successful change;
//! a background task matches it against the hooks, groups changes for `debounce_secs`, and runs the
//! hook's action. Note contents are never sent. Pending changes are kept in memory only.
//!
//! Destinations: an admin owner may use any address. Anyone else is refused private, loopback,
//! link-local and other non-public addresses, and the check is made on the address the connection
//! actually goes to (see `deliver`), so a name that changes its address cannot get past it.
//!
//! Users manage their hooks through `hook_ops` (API, MCP) and `hooks_view` (`/account/hooks`); the
//! server writes the files. The old single `<data>/hooks.toml` is split into the user files once,
//! at startup (`migrate`).
//!
//! To add another kind of action, add a variant to [`Action`] and an arm in `deliver`.

use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    fs,
    io::{self, Write},
    net::{IpAddr, SocketAddr},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper_util::{
    client::legacy::{
        connect::{dns::Name, HttpConnector},
        Client,
    },
    rt::TokioExecutor,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::{sync::mpsc, time::Instant};

use crate::{
    config::{Config, Role},
    error::VaultError,
    hook_secrets::seal_hook,
    http::AppState,
    paths,
};

/// Directory inside the data dir with one `<user>.toml` per user.
pub const DIR: &str = "hooks";
/// The single file of earlier versions; split into `DIR` by `migrate`.
pub const LEGACY_FILE: &str = "hooks.toml";
/// Changes waiting for the dispatcher; more than this are dropped (and logged).
const QUEUE: usize = 4096;
const SEND_TIMEOUT: Duration = Duration::from_secs(30);
/// Limits for users who are not admins (applied at load; `hook_ops` refuses them up front).
pub const MIN_DEBOUNCE_SECS: u64 = 10;
pub const MAX_PER_HOUR: u32 = 60;
pub const MAX_HOOKS_PER_USER: usize = 20;

/// Serializes every write of a user file (one server process).
static WRITE: Mutex<()> = Mutex::new(());

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Created,
    Updated,
    Deleted,
    Moved,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Created => "created",
            Kind::Updated => "updated",
            Kind::Deleted => "deleted",
            Kind::Moved => "moved",
        }
    }
}

/// One successful change, as the store reports it. Paths are relative to the notes root.
#[derive(Debug, Clone)]
pub struct Change {
    pub kind: Kind,
    pub path: String,
    /// Source of a move.
    pub from: Option<String>,
    pub actor: String,
}

/// `<data>/hooks/<user>.toml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserFile {
    /// The user's `created_at` when this file was written. A user who is deleted and created again
    /// under the same name does not inherit the old hooks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_created_at: Option<u64>,
    #[serde(default, rename = "hook", skip_serializing_if = "Vec::is_empty")]
    pub hooks: Vec<Hook>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hook {
    pub name: String,
    /// The user whose read access limits what this hook is told about. Set from the file name.
    #[serde(skip)]
    pub owner: String,
    /// The owner is an admin: any destination is allowed. Set when the file is loaded.
    #[serde(skip)]
    pub trusted: bool,
    /// Folders (or single notes) to watch, as full paths from the notes root. `""` is everything.
    pub folders: Vec<String>,
    /// Which changes count. Empty: all.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub events: Vec<Kind>,
    /// Glob the note path must match, e.g. `*.md` or `**/to-morgan/*`.
    #[serde(default, rename = "match", skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
    /// Changes made by these users are ignored (stops a hook reacting to its own agent).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skip_users: Vec<String>,
    /// Changes are collected this long after the first one, then sent together.
    #[serde(default = "default_debounce")]
    pub debounce_secs: u64,
    /// Calls per rolling hour; further changes wait.
    #[serde(default = "default_rate")]
    pub max_per_hour: u32,
    /// Secret header names that must have a value before the hook sends (see `hook_secrets`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_secrets: Vec<String>,
    pub action: Action,
}

fn default_debounce() -> u64 {
    60
}

fn default_rate() -> u32 {
    20
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
pub enum Action {
    /// HTTP POST of a JSON body.
    Webhook {
        url: String,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        headers: BTreeMap<String, String>,
        /// Headers for tokens. Stored here only: listings show the names, never the values.
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        secret_headers: BTreeMap<String, String>,
        /// JSON body template; see `render`. Absent: `{"hook", "changes"}`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        body: Option<toml::Value>,
    },
}

/// Headers the hook may not set (the client sets them, or they change how the request is read).
const FORBIDDEN_HEADERS: [&str; 8] = ["host", "content-length", "transfer-encoding", "connection", "upgrade", "keep-alive", "te", "trailer"];

/// Path of one user's file.
pub fn user_file(data_dir: &Path, owner: &str) -> PathBuf {
    data_dir.join(DIR).join(format!("{owner}.toml"))
}

/// A user name that is safe as a file name (no path parts, not hidden).
pub fn owner_ok(owner: &str) -> bool {
    !owner.starts_with('.') && crate::config::check_user_name(owner).is_ok()
}

/// A hook name: 1 to 64 letters, digits, `.`, `_` or `-`, not starting with `.`.
pub fn name_ok(name: &str) -> bool {
    (1..=64).contains(&name.len()) && !name.starts_with('.') && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// A folder path as stored: `""` (the root) or `a/b` with no empty, `.` or `..` parts.
pub fn folder_ok(folder: &str) -> bool {
    folder.is_empty() || folder.split('/').all(|c| !c.is_empty() && c != "." && c != "..")
}

/// Whether a header name and value may be sent by a hook.
pub fn header_ok(name: &str, value: &str) -> Result<(), String> {
    let n = name.to_ascii_lowercase();
    if n.starts_with("proxy-") || FORBIDDEN_HEADERS.contains(&n.as_str()) {
        return Err(format!("header '{name}' cannot be set by a hook"));
    }
    hyper::header::HeaderName::from_bytes(name.as_bytes()).map_err(|_| format!("header name '{name}' is not valid"))?;
    hyper::header::HeaderValue::from_str(value).map_err(|_| format!("value of header '{name}' is not valid"))?;
    Ok(())
}

/// Shape checks that apply to every hook, whoever owns it. Errors name the problem, never a value.
pub fn check(h: &Hook) -> Result<(), String> {
    if !name_ok(&h.name) {
        return Err(format!("hook name '{}' is not valid", h.name));
    }
    if h.folders.is_empty() || !h.folders.iter().all(|f| folder_ok(f)) {
        return Err(format!("hook '{}': folders must be non-empty paths", h.name));
    }
    if h.max_per_hour == 0 {
        return Err(format!("hook '{}': max_per_hour must be at least 1", h.name));
    }
    let Action::Webhook { url, headers, secret_headers, .. } = &h.action;
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return Err(format!("hook '{}': url must start with https:// or http://", h.name));
    }
    for (k, v) in headers.iter().chain(secret_headers.iter()) {
        header_ok(k, v).map_err(|e| format!("hook '{}': {e}", h.name))?;
    }
    Ok(())
}

/// Whether a destination host is refused for non-admin owners without looking it up: a literal
/// non-public address, or a local name. Names that resolve to a private address are refused at
/// delivery, by the resolver in `deliver`.
pub fn host_refused(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
    if let Ok(ip) = h.parse::<IpAddr>() {
        return !is_public(ip);
    }
    h.is_empty() || h == "localhost" || h.ends_with(".localhost") || h.ends_with(".local") || h.ends_with(".internal") || !h.contains('.')
}

/// True for addresses on the public internet: not loopback, private, link-local, shared (CGNAT),
/// documentation, multicast, reserved, or an IPv4 address inside an IPv6 one.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
                || (o[0] == 198 && (o[1] & 0xfe) == 18)
                || o[0] >= 240)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public(IpAddr::V4(v4));
            }
            let s = v6.segments();
            if s[0] == 0x64 && s[1] == 0xff9b {
                // NAT64 (64:ff9b::/96) carries an IPv4 address in its last 32 bits.
                let [a, b] = [(s[6] >> 8) as u8, s[6] as u8];
                let [c, d] = [(s[7] >> 8) as u8, s[7] as u8];
                return is_public(IpAddr::V4(std::net::Ipv4Addr::new(a, b, c, d)));
            }
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] == 0x2001 && s[1] == 0x0db8))
        }
    }
}

/// The addresses a connection may use: all of them for an admin owner, else only the public ones.
pub fn allowed_addrs(addrs: Vec<SocketAddr>, trusted: bool) -> Vec<SocketAddr> {
    addrs.into_iter().filter(|a| trusted || is_public(a.ip())).collect()
}

/// Parse one user file. A missing file is empty.
pub fn read_file(path: &Path) -> Result<UserFile, String> {
    match fs::read_to_string(path) {
        Ok(t) => toml::from_str(&t).map_err(|e| format!("{}: {e}", path.display())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(UserFile::default()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// Write a user file atomically (temp file, mode 600, rename). No hooks: the file is removed.
fn write_file(path: &Path, file: &UserFile) -> io::Result<()> {
    if file.hooks.is_empty() {
        return match fs::remove_file(path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        };
    }
    let dir = path.parent().unwrap_or(Path::new("."));
    fs::create_dir_all(dir)?;
    let text = toml::to_string_pretty(file).map_err(io::Error::other)?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("hooks");
    let tmp = dir.join(format!(".{name}.tmp-{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    {
        let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)
}

/// Read-modify-write one user's file under the write lock. `created_at` is the user's
/// `created_at`, stored so the file cannot pass to a later user of the same name.
pub fn update<T>(data_dir: &Path, owner: &str, created_at: Option<u64>, f: impl FnOnce(&mut UserFile) -> Result<T, VaultError>) -> Result<T, VaultError> {
    let _guard = WRITE.lock().unwrap_or_else(|e| e.into_inner());
    let path = user_file(data_dir, owner);
    let mut file = read_file(&path).map_err(VaultError::internal)?;
    let out = f(&mut file)?;
    file.user_created_at = created_at;
    write_file(&path, &file).map_err(|e| VaultError::internal(format!("saving hooks: {e}")))?;
    Ok(out)
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Legacy {
    #[serde(default, rename = "hook")]
    hooks: Vec<LegacyHook>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyHook {
    name: String,
    owner: String,
    folders: Vec<String>,
    #[serde(default)]
    events: Vec<Kind>,
    #[serde(default, rename = "match")]
    pattern: Option<String>,
    #[serde(default)]
    skip_users: Vec<String>,
    #[serde(default = "default_debounce")]
    debounce_secs: u64,
    #[serde(default = "default_rate")]
    max_per_hour: u32,
    action: LegacyAction,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
enum LegacyAction {
    Webhook {
        url: String,
        #[serde(default)]
        headers: BTreeMap<String, String>,
        #[serde(default)]
        secret_headers_file: Option<PathBuf>,
        #[serde(default)]
        body: Option<toml::Value>,
    },
}

/// Split `<data>/hooks.toml` into the user files, once. Every hook is kept: the file is renamed to
/// `hooks.toml.migrated-<unix time>`, never deleted. Any problem stops the migration before a
/// file is written, so the old file stays as it was. `secret_headers_file` contents are copied
/// into the user's own file. Returns the number of hooks moved.
pub fn migrate(data_dir: &Path) -> Result<usize, String> {
    let legacy = data_dir.join(LEGACY_FILE);
    let text = match fs::read_to_string(&legacy) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(format!("{LEGACY_FILE}: {e}")),
    };
    let old: Legacy = toml::from_str(&text).map_err(|e| format!("{LEGACY_FILE}: {e}"))?;
    let cfg = Config::load(&data_dir.join("vault.toml")).map_err(|e| format!("vault.toml: {}", e.message))?;
    let _guard = WRITE.lock().unwrap_or_else(|e| e.into_inner());
    let mut by_owner: BTreeMap<String, Vec<Hook>> = BTreeMap::new();
    let mut secret_files: Vec<PathBuf> = Vec::new();
    let mut moved = 0;
    for h in old.hooks {
        let label = h.name.clone();
        let abort = |m: String| format!("{LEGACY_FILE}: hook '{label}': {m}; nothing was changed");
        if !owner_ok(&h.owner) {
            return Err(abort("the owner is not a valid user name".into()));
        }
        let LegacyAction::Webhook { url, headers, secret_headers_file, body } = h.action.clone();
        let mut secret = BTreeMap::new();
        let secret_file = secret_headers_file.clone();
        if let Some(file) = secret_headers_file {
            let t = fs::read_to_string(data_dir.join(&file)).map_err(|e| abort(format!("secret_headers_file: {e}")))?;
            for line in t.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
                let (k, v) = line.split_once(':').ok_or_else(|| abort("a secret_headers_file line has no ':'".into()))?;
                secret.insert(k.trim().to_string(), v.trim().to_string());
            }
        }
        let hook = Hook {
            name: h.name.clone(),
            owner: h.owner.clone(),
            trusted: false,
            folders: h.folders,
            events: h.events,
            pattern: h.pattern,
            skip_users: h.skip_users,
            debounce_secs: h.debounce_secs,
            max_per_hour: h.max_per_hour,
            required_secrets: Vec::new(),
            action: Action::Webhook { url, headers, secret_headers: secret, body },
        };
        check(&hook).map_err(|e| abort(e))?;
        if let Some(file) = &secret_file {
            secret_files.push(file.clone());
        }
        by_owner.entry(h.owner.clone()).or_default().push(hook);
        moved += 1;
    }
    // Check every write before making any: a name already in a user file would be a duplicate.
    let mut out: Vec<(PathBuf, UserFile)> = Vec::new();
    for (owner, mut hooks) in by_owner {
        let path = user_file(data_dir, &owner);
        let mut file = read_file(&path)?;
        let have: HashSet<String> = file.hooks.iter().map(|h| h.name.clone()).collect();
        if let Some(dup) = hooks.iter().find(|h| have.contains(&h.name)) {
            return Err(format!("{LEGACY_FILE}: hook '{}' already exists in the user's file; nothing was changed", dup.name));
        }
        // The secrets go in sealed, so no plain copy is ever written to a user file.
        for h in hooks.iter_mut() {
            h.owner = owner.clone();
            seal_hook(data_dir, h, true).map_err(|e| format!("{LEGACY_FILE}: hook '{}': {e}; nothing was changed", h.name))?;
        }
        file.user_created_at = cfg.user(&owner).and_then(|u| u.created_at);
        file.hooks.extend(hooks);
        out.push((path, file));
    }
    for (path, file) in &out {
        write_file(path, file).map_err(|e| format!("writing {}: {e}", path.display()))?;
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    fs::rename(&legacy, data_dir.join(format!("{LEGACY_FILE}.migrated-{now}"))).map_err(|e| format!("renaming {LEGACY_FILE}: {e}"))?;
    // The old backup names these files but holds no secret values. The files themselves still do:
    // they are left in place for the operator to check and delete.
    for f in secret_files {
        eprintln!("vault: hooks: {} still holds plain text secrets; the server copied them encrypted and did not delete it. Check it and delete it yourself.", f.display());
    }
    Ok(moved)
}

/// Load every user's hooks. Files of missing, disabled or earlier users are skipped (so disabling or
/// deleting a user stops their hooks), and a file or hook that does not check is logged and skipped.
/// Non-admin owners get the floor and ceiling of `MIN_DEBOUNCE_SECS` and `MAX_PER_HOUR`.
pub fn load(data_dir: &Path) -> Result<Vec<Hook>, String> {
    let cfg = Config::load(&data_dir.join("vault.toml")).map_err(|e| format!("vault.toml: {}", e.message))?;
    let dir = data_dir.join(DIR);
    let mut paths: Vec<PathBuf> = match fs::read_dir(&dir) {
        Ok(rd) => rd.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.extension().is_some_and(|x| x == "toml")).collect(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("{DIR}: {e}")),
    };
    paths.sort();
    let key = crate::hook_secrets::read_key(data_dir);
    let mut out = Vec::new();
    for path in paths {
        let Some(owner) = path.file_stem().and_then(|s| s.to_str()).map(str::to_string) else { continue };
        if !owner_ok(&owner) {
            continue;
        }
        let Some(user) = cfg.user(&owner).filter(|u| u.is_active()) else { continue };
        let file = match read_file(&path) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("vault: hooks: {e}");
                continue;
            }
        };
        if file.user_created_at != user.created_at {
            eprintln!("vault: hooks: {owner}: file was made for an earlier user of that name; ignored");
            continue;
        }
        let trusted = user.role == Role::Admin;
        let mut names = HashSet::new();
        for mut h in file.hooks {
            h.owner = owner.clone();
            h.trusted = trusted;
            if let Err(e) = check(&h) {
                eprintln!("vault: hooks: {owner}: {e}");
                continue;
            }
            if !names.insert(h.name.clone()) {
                eprintln!("vault: hooks: {owner}: hook '{}' listed twice; the second is ignored", h.name);
                continue;
            }
            if !trusted {
                h.debounce_secs = h.debounce_secs.max(MIN_DEBOUNCE_SECS);
                h.max_per_hour = h.max_per_hour.min(MAX_PER_HOUR).max(1);
            }
            let name = h.name.clone();
            match crate::hook_secrets::open_hook(&key, h) {
                Ok(h) => out.push(h),
                Err(st) => eprintln!("vault: hooks: {owner}/{name}: {}", st.text()),
            }
        }
    }
    Ok(out)
}

/// A change as one hook sees it: paths are written the way the owner would use them
/// (`@user/...` inside another user's home).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    pub kind: Kind,
    pub path: String,
    pub from: Option<String>,
    pub actor: String,
}

/// What `hook` learns from `change`, if anything. A move into the watched folders counts as
/// `created`, out of them as `deleted`, within them as `moved`.
pub fn matches(state: &AppState, cfg: &Config, hook: &Hook, change: &Change) -> Option<Seen> {
    if hook.skip_users.iter().any(|u| u.eq_ignore_ascii_case(&change.actor)) {
        return None;
    }
    let principal = cfg.session_principal(&hook.owner)?;
    let principal = state.store.with_shares(cfg, &principal, crate::util::now_secs()).ok()?;
    let watched = |p: &str| {
        hook.folders.iter().any(|f| paths::covers(f.trim_matches('/'), p))
            && hook.pattern.as_deref().is_none_or(|g| crate::find::glob_match(g, p))
            && state.store.can_read(&principal, p)
    };
    let shown = |p: &str| as_owner(cfg, &principal, p);
    let now_in = watched(&change.path);
    let was_in = change.from.as_deref().is_some_and(watched);
    let (kind, path, from) = match (change.kind, was_in, now_in) {
        (Kind::Moved, true, true) => (Kind::Moved, &change.path, change.from.as_deref()),
        (Kind::Moved, false, true) => (Kind::Created, &change.path, None),
        (Kind::Moved, true, false) => (Kind::Deleted, change.from.as_ref()?, None),
        (kind, _, true) => (kind, &change.path, None),
        _ => return None,
    };
    if !hook.events.is_empty() && !hook.events.contains(&kind) {
        return None;
    }
    Some(Seen { kind, path: shown(path), from: from.map(shown), actor: change.actor.clone() })
}

fn as_owner(cfg: &Config, principal: &crate::config::Token, path: &str) -> String {
    let head = path.split('/').next().unwrap_or("");
    let other = !head.eq_ignore_ascii_case(&principal.user) && cfg.users.iter().any(|u| u.name.eq_ignore_ascii_case(head));
    if other {
        format!("@{path}")
    } else {
        path.to_string()
    }
}

/// The JSON body. In template strings `{hook}`, `{count}`, `{paths}` (comma separated),
/// `{events}` and `{actors}` are replaced; a string that is exactly `{changes}` becomes the list.
pub fn render(template: Option<&toml::Value>, hook: &str, changes: &[Seen]) -> Value {
    let list: Vec<Value> = changes
        .iter()
        .map(|c| {
            let mut v = json!({"event": c.kind.name(), "path": c.path, "actor": c.actor});
            if let Some(f) = &c.from {
                v["from"] = json!(f);
            }
            v
        })
        .collect();
    let Some(t) = template else {
        return json!({"hook": hook, "changes": list});
    };
    let unique = |f: &dyn Fn(&Seen) -> String| {
        let mut out: Vec<String> = Vec::new();
        for c in changes {
            let s = f(c);
            if !out.contains(&s) {
                out.push(s);
            }
        }
        out.join(", ")
    };
    let vars = [
        ("{hook}", hook.to_string()),
        ("{count}", changes.len().to_string()),
        ("{events}", unique(&|c| c.kind.name().to_string())),
        ("{actors}", unique(&|c| c.actor.clone())),
        // Last: a note name must not be able to smuggle another placeholder in.
        ("{paths}", unique(&|c| c.path.clone())),
    ];
    fill(t, &vars, &Value::Array(list))
}

fn fill(t: &toml::Value, vars: &[(&str, String)], changes: &Value) -> Value {
    match t {
        toml::Value::String(s) if s == "{changes}" => changes.clone(),
        toml::Value::String(s) => Value::String(vars.iter().fold(s.clone(), |s, (k, v)| s.replace(k, v))),
        toml::Value::Integer(i) => json!(i),
        toml::Value::Float(f) => json!(f),
        toml::Value::Boolean(b) => json!(b),
        toml::Value::Datetime(d) => json!(d.to_string()),
        toml::Value::Array(a) => Value::Array(a.iter().map(|x| fill(x, vars, changes)).collect()),
        toml::Value::Table(m) => Value::Object(m.iter().map(|(k, x)| (k.clone(), fill(x, vars, changes))).collect()),
    }
}

/// Why a delivery failed. `status` is the HTTP status when the receiver answered.
#[derive(Debug)]
pub struct Failure {
    pub message: String,
    pub status: Option<u16>,
    /// Worth trying again (network, 429, 5xx).
    pub retry: bool,
    pub retry_after: Option<Duration>,
}

impl Failure {
    fn fatal(message: String) -> Failure {
        Failure { message, status: None, retry: false, retry_after: None }
    }
}

const REFUSED: &str = "destination refused: private, local or link-local addresses need an admin owner";

/// Run the hook's action once. Returns the HTTP status. Redirects are not followed.
///
/// For a non-admin owner the resolver hands the connector only public addresses, so the connection
/// can only go to one of them (a name that later points at a private address is not used).
pub async fn deliver(hook: &Hook, changes: &[Seen]) -> Result<u16, Failure> {
    let Action::Webhook { url, headers, secret_headers, body } = &hook.action;
    let uri: hyper::Uri = url.parse().map_err(|_| Failure::fatal("bad url".into()))?;
    if !hook.trusted && host_refused(uri.host().unwrap_or("")) {
        return Err(Failure::fatal(REFUSED.into()));
    }
    let mut req = hyper::Request::post(url.as_str());
    let mut has_type = false;
    for (k, v) in headers.iter().chain(secret_headers.iter()) {
        has_type |= k.eq_ignore_ascii_case("content-type");
        req = req.header(k.as_str(), v.as_str());
    }
    if !has_type {
        req = req.header("content-type", "application/json");
    }
    let payload = render(body.as_ref(), &hook.name, changes).to_string();
    let req = req.body(Full::new(Bytes::from(payload))).map_err(|_| Failure::fatal("bad url or header".into()))?;

    let refused = Arc::new(AtomicBool::new(false));
    let trusted = hook.trusted;
    let flag = refused.clone();
    let resolver = tower::service_fn(move |name: Name| {
        let flag = flag.clone();
        async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((name.as_str(), 0)).await?.collect();
            let kept = allowed_addrs(addrs, trusted);
            if kept.is_empty() {
                flag.store(true, Ordering::SeqCst);
                return Err(io::Error::other("no allowed address"));
            }
            Ok::<_, io::Error>(kept.into_iter())
        }
    });
    let mut http = HttpConnector::new_with_resolver(resolver);
    http.enforce_http(false);
    let tls = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(crate::peer::client::tls_config_with_roots(webpki_roots()))
        .https_or_http()
        .enable_http1()
        .wrap_connector(http);
    let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build(tls);
    let network = |message: String| Failure { message, status: None, retry: true, retry_after: None };
    let res = match tokio::time::timeout(SEND_TIMEOUT, client.request(req)).await {
        Err(_) => return Err(network("timed out".into())),
        Ok(Err(e)) => {
            return Err(if refused.load(Ordering::SeqCst) { Failure::fatal(REFUSED.into()) } else { network(format!("request failed: {e}")) });
        }
        Ok(Ok(r)) => r,
    };
    let status = res.status().as_u16();
    let retry_after = res.headers().get("retry-after").and_then(|v| v.to_str().ok()).and_then(|v| v.parse().ok()).map(Duration::from_secs);
    // Drain so the connection ends cleanly; the content is not used.
    let _ = tokio::time::timeout(SEND_TIMEOUT, res.into_body().collect()).await;
    match status {
        200..=299 => Ok(status),
        _ => Err(Failure { message: format!("HTTP {status}"), status: Some(status), retry: status == 429 || status >= 500, retry_after }),
    }
}

fn webpki_roots() -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots
}

/// Waits between attempts; after the last one the batch is dropped.
pub fn default_backoff() -> Vec<Duration> {
    [10, 30, 120, 600].map(Duration::from_secs).to_vec()
}

struct Batch {
    due: Instant,
    /// Latest change per path, in path order.
    changes: BTreeMap<String, Seen>,
}

/// Keep the latest change per path, except that a note that is new in this batch and then
/// edited is still new.
fn add(changes: &mut BTreeMap<String, Seen>, mut seen: Seen) {
    if seen.kind == Kind::Updated && changes.get(&seen.path).is_some_and(|c| c.kind == Kind::Created) {
        seen.kind = Kind::Created;
    }
    changes.insert(seen.path.clone(), seen);
}

/// Key of one hook: owner and name (names are unique per owner).
fn key(h: &Hook) -> String {
    format!("{}\u{0}{}", h.owner, h.name)
}

/// Connect the store to a dispatcher task. Call once, inside a tokio runtime. Migrates the old
/// `hooks.toml` first, if there is one.
pub fn spawn(state: Arc<AppState>, backoff: Vec<Duration>) -> tokio::task::JoinHandle<()> {
    let (tx, rx) = mpsc::channel::<Change>(QUEUE);
    state.store.on_change(Box::new(move |c| {
        if tx.try_send(c).is_err() {
            eprintln!("vault: hooks: queue full, a change was dropped");
        }
    }));
    match migrate(&state.data_dir) {
        Ok(0) => {}
        Ok(n) => println!("vault: hooks: {n} hook(s) moved from {LEGACY_FILE} to per-user files"),
        Err(e) => eprintln!("vault: hooks: migration stopped: {e}"),
    }
    if crate::hook_secrets::key_path(&state.data_dir).1 {
        eprintln!("vault: hooks: the secret key is inside the data dir; move it outside and set {} (docs/HOOKS.md)", crate::hook_secrets::ENV);
    }
    if let Err(e) = protect(&state.data_dir) {
        eprintln!("vault: hooks: encrypting secrets: {e}");
    }
    match load(&state.data_dir) {
        Ok(h) if !h.is_empty() => println!("vault: {} hook(s) loaded", h.len()),
        Ok(_) => {}
        Err(e) => eprintln!("vault: hooks: {e}"),
    }
    // The dispatcher must not keep the state (and with it the sender) alive by itself.
    let weak = Arc::downgrade(&state);
    tokio::spawn(dispatch(weak, rx, Arc::new(backoff)))
}

async fn dispatch(state: std::sync::Weak<AppState>, mut rx: mpsc::Receiver<Change>, backoff: Arc<Vec<Duration>>) {
    let mut pending: HashMap<String, Batch> = HashMap::new();
    let mut sent: HashMap<String, VecDeque<Instant>> = HashMap::new();
    let hour = Duration::from_secs(3600);
    loop {
        let next = pending.values().map(|b| b.due).min();
        let change = tokio::select! {
            c = rx.recv() => match c {
                Some(c) => Some(c),
                None => return,
            },
            _ = tokio::time::sleep_until(next.unwrap_or_else(|| Instant::now() + hour)) => None,
        };
        let Some(state) = state.upgrade() else { return };
        // Read on each use, so a hook saved through the API takes effect without a restart.
        let hooks = match load(&state.data_dir) {
            Ok(h) => h,
            Err(e) => {
                eprintln!("vault: hooks: {e}");
                Vec::new()
            }
        };
        if let Some(change) = change {
            let cfg = state.config();
            for hook in &hooks {
                if let Some(seen) = matches(&state, &cfg, hook, &change) {
                    let due = Instant::now() + Duration::from_secs(hook.debounce_secs);
                    let batch = pending.entry(key(hook)).or_insert_with(|| Batch { due, changes: BTreeMap::new() });
                    add(&mut batch.changes, seen);
                }
            }
        }
        let now = Instant::now();
        let ready: Vec<String> = pending.iter().filter(|(_, b)| b.due <= now).map(|(n, _)| n.clone()).collect();
        for k in ready {
            // A hook that is gone now (its user was disabled or deleted, or it was removed) sends nothing.
            let Some(hook) = hooks.iter().find(|h| key(h) == k) else {
                pending.remove(&k);
                continue;
            };
            let times = sent.entry(k.clone()).or_default();
            while times.front().is_some_and(|t| now.duration_since(*t) >= hour) {
                times.pop_front();
            }
            if times.len() >= hook.max_per_hour as usize {
                let free = times.front().map_or(now, |t| *t + hour);
                if let Some(b) = pending.get_mut(&k) {
                    b.due = free;
                }
                continue;
            }
            times.push_back(now);
            if let Some(batch) = pending.remove(&k) {
                let changes = batch.changes.into_values().collect();
                tokio::spawn(send_with_retries(hook.clone(), changes, backoff.clone()));
            }
        }
    }
}

async fn send_with_retries(hook: Hook, changes: Vec<Seen>, backoff: Arc<Vec<Duration>>) {
    let mut attempt = 0;
    loop {
        match deliver(&hook, &changes).await {
            Ok(status) => {
                println!("vault: hook '{}' ({}): sent {} change(s), HTTP {status}", hook.name, hook.owner, changes.len());
                return;
            }
            Err(f) => {
                let wait = backoff.get(attempt).copied().filter(|_| f.retry);
                let Some(wait) = wait else {
                    eprintln!("vault: hook '{}' ({}): gave up on {} change(s): {}", hook.name, hook.owner, changes.len(), f.message);
                    return;
                };
                attempt += 1;
                eprintln!("vault: hook '{}' ({}): {}, retrying", hook.name, hook.owner, f.message);
                tokio::time::sleep(f.retry_after.map_or(wait, |r| r.max(wait))).await;
            }
        }
    }
}

/// The hooks of one owner, as stored (for the owner's own listing).
pub fn of_owner(data_dir: &Path, owner: &str) -> Result<UserFile, String> {
    let mut file = read_file(&user_file(data_dir, owner))?;
    for h in file.hooks.iter_mut() {
        h.owner = owner.to_string();
    }
    Ok(file)
}

/// Seal any secret value still in plain text in the user files (startup). Each file is written
/// back only if something changed. A file that cannot be sealed is logged and left as it is, so its
/// hooks stay off. Returns the number of files rewritten.
pub fn protect(data_dir: &Path) -> Result<usize, String> {
    let _guard = WRITE.lock().unwrap_or_else(|e| e.into_inner());
    let dir = data_dir.join(DIR);
    let rd = match fs::read_dir(&dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(format!("{DIR}: {e}")),
    };
    let mut paths: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.extension().is_some_and(|x| x == "toml")).collect();
    paths.sort();
    let mut written = 0;
    for path in paths {
        let Some(owner) = path.file_stem().and_then(|s| s.to_str()).map(str::to_string) else { continue };
        if !owner_ok(&owner) {
            continue;
        }
        let mut file = match read_file(&path) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("vault: hooks: {e}");
                continue;
            }
        };
        let mut changed = false;
        for h in file.hooks.iter_mut() {
            h.owner = owner.clone();
            match seal_hook(data_dir, h, false) {
                Ok(c) => changed |= c,
                Err(e) => eprintln!("vault: hooks: {owner}/{}: secrets not encrypted: {e}", h.name),
            }
        }
        if changed {
            match write_file(&path, &file) {
                Ok(()) => written += 1,
                Err(e) => eprintln!("vault: hooks: {owner}: could not save encrypted secrets: {}", e.kind()),
            }
        }
    }
    Ok(written)
}

pub fn make_seen_sample(hook: &Hook) -> Seen {
    let folder = hook.folders.first().map(|f| f.trim_matches('/')).unwrap_or("");
    let path = if folder.is_empty() { "hook-test.md".to_string() } else { format!("{folder}/hook-test.md") };
    Seen { kind: Kind::Created, path, from: None, actor: "hook-test".to_string() }
}
