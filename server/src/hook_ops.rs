//! Users' own change hooks (docs/HOOKS.md): `list_hooks`, `set_hook`, `remove_hook`, `test_hook`,
//! and `set_secrets` (the web page for typing secret values). The API, MCP and `/account/hooks`
//! all call these functions, so the rules are the same everywhere.
//!
//! Every call acts on the token's own user; there is no way to name another owner. Only a full
//! principal may use them (the web session, or a token that is not narrowed); a read-only or narrowed
//! token is refused, because a hook's folders and destination are its owner's to decide. Saving,
//! removing, testing and setting secrets also need a readwrite grant. A hook is saved with the
//! owner's grants and reads nothing its owner cannot read.
//!
//! Non-admin owners: destinations must be public (checked again at delivery, see `hooks::deliver`),
//! debounce is at least `MIN_DEBOUNCE_SECS`, `max_per_hour` at most `MAX_PER_HOUR`, and at most
//! `MAX_HOOKS_PER_USER` hooks. A test send is rate limited per user and returns only the status.
//! Secret header values are sealed in the user's file (`hook_secrets`) and never listed or returned.
//! When a hook needs a secret, the reply carries the link where the user types it in.

use std::{
    collections::{BTreeMap, VecDeque},
    future::Future,
    path::Path,
    sync::Mutex,
    time::{Duration, Instant},
};

use serde::Deserialize;
use serde_json::{json, Value};

use crate::{
    api::Args,
    audit,
    config::{Access, Config, Role, Token},
    error::{Result, VaultError},
    hook_secrets::{self, Status},
    hooks::{self, Action, Hook, Kind, MAX_HOOKS_PER_USER, MAX_PER_HOUR, MIN_DEBOUNCE_SECS},
    store::{is_full_principal, Store},
};

/// Operation names (also the MCP tool names). `set_secrets` is web only.
pub const TOOLS: [&str; 4] = ["list_hooks", "set_hook", "remove_hook", "test_hook"];

const FULL: &str = "hooks need the web session or a full-access token (not a narrowed or read-only one)";
const READ_ONLY: &str = "this token is read only: hooks can only be changed with a readwrite grant";
const MAX_BODY_TEXT: usize = 8192;
const MAX_VALUE: usize = 4096;

/// One hook as sent by the caller (`set_hook`'s `hook` argument, or the web form).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Spec {
    pub name: String,
    pub folders: Vec<String>,
    #[serde(default)]
    pub events: Vec<Kind>,
    #[serde(default, rename = "match")]
    pub pattern: Option<String>,
    #[serde(default)]
    pub skip_users: Vec<String>,
    #[serde(default)]
    pub debounce_secs: Option<u64>,
    #[serde(default)]
    pub max_per_hour: Option<u32>,
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Omitted on an update: the stored secret headers are kept. Given (even empty): replaces them.
    #[serde(default)]
    pub secret_headers: Option<BTreeMap<String, String>>,
    /// Secret header names the hook needs. Their values are typed in on the web page, not here.
    #[serde(default)]
    pub required_secrets: Vec<String>,
    #[serde(default)]
    pub body: Option<Value>,
}

fn bad(m: impl Into<String>) -> VaultError {
    VaultError::bad_request(m)
}

/// Who is acting, checked once per call.
struct Who {
    trusted: bool,
    created_at: Option<u64>,
    /// `https://<public name>` (or http when the server is not https): the base of the secret link.
    /// `None` when no public name is configured; the link is then not given.
    base: Option<String>,
}

fn gate(data: &Path, token: &Token, write: bool) -> Result<Who> {
    let cfg = Config::load(&data.join("vault.toml"))?;
    let user = cfg.user(&token.user).filter(|u| u.is_active()).ok_or_else(|| VaultError::forbidden("hooks belong to an active user"))?;
    if !is_full_principal(&cfg, token) {
        return Err(VaultError::forbidden(FULL));
    }
    if write && !token.grants.iter().any(|g| g.access == Access::ReadWrite) {
        return Err(VaultError::forbidden(READ_ONLY));
    }
    Ok(Who { trusted: user.role == Role::Admin, created_at: user.created_at, base: public_base(&cfg) })
}

/// The public address the secret pages live at. Taken from the configured `[peer] host` only,
/// never from a request's Host header.
fn public_base(cfg: &Config) -> Option<String> {
    cfg.peer_host.as_ref().map(|h| format!("{}://{h}", if cfg.public_https { "https" } else { "http" }))
}

/// The page where the owner types the secret values of one hook.
pub fn secret_link(base: Option<&str>, name: &str) -> Value {
    let path = format!("/account/hooks/secret/{name}");
    json!({ "path": path, "url": base.map(|b| format!("{b}{path}")) })
}

fn via(token: &Token) -> String {
    if token.label.starts_with("session:") {
        token.label.clone()
    } else {
        format!("token:{}", token.label)
    }
}

fn record(data: &Path, action: &str, token: &Token, result: &str) {
    audit::record(data, &audit::Event { action, actor: &token.user, via: &via(token), path: None, result, ip: "-" });
}

fn code(r: &Result<Value>) -> &'static str {
    match r {
        Ok(_) => "ok",
        Err(e) => e.code(),
    }
}

/// Run one hook operation for an authenticated token. `a` holds `hook` (set) or `name` (others).
pub fn dispatch(store: &Store, token: &Token, op: &str, a: &Args) -> Result<Value> {
    let data = store.data_dir();
    match op {
        "list_hooks" => list(data, token),
        "set_hook" => save(data, token, a.hook.clone().ok_or_else(|| bad("hook is required: an object with name, folders, url and the other fields"))?),
        "remove_hook" => remove(data, token, a.name.as_deref().ok_or_else(|| bad("name is required"))?),
        _ => test(data, token, a.name.as_deref().ok_or_else(|| bad("name is required"))?),
    }
}

/// The caller's own hooks: `{hooks: [...], max_hooks}`. Secret values are never included; each
/// hook says whether it is ready, and which secrets are missing, with the link to type them in.
pub fn list(data: &Path, token: &Token) -> Result<Value> {
    let who = gate(data, token, false)?;
    let file = hooks::of_owner(data, &token.user).map_err(VaultError::internal)?;
    let key = hook_secrets::read_key(data);
    let rows: Vec<Value> = file.hooks.iter().map(|h| view(h, &hook_secrets::status_of(&key, h), who.base.as_deref())).collect();
    Ok(json!({ "hooks": rows, "max_hooks": MAX_HOOKS_PER_USER }))
}

/// Create or replace one of the caller's hooks by name. Returns the saved hook.
pub fn save(data: &Path, token: &Token, raw: Value) -> Result<Value> {
    let r = save_inner(data, token, raw);
    record(data, "hook.set", token, code(&r));
    r
}

fn save_inner(data: &Path, token: &Token, raw: Value) -> Result<Value> {
    let who = gate(data, token, true)?;
    let spec: Spec = serde_json::from_value(raw).map_err(|e| bad(format!("invalid hook: {e}")))?;
    let (hook, keep_secrets) = build(spec, &token.user, who.trusted)?;
    let name = hook.name.clone();
    let base = who.base.clone();
    hooks::update(data, &token.user, who.created_at, |file| {
        let mut hook = hook;
        match file.hooks.iter().position(|h| h.name == name) {
            Some(i) => {
                if keep_secrets {
                    let Action::Webhook { secret_headers: new, .. } = &mut hook.action;
                    let Action::Webhook { secret_headers: old, .. } = &file.hooks[i].action;
                    *new = old.clone();
                }
                file.hooks[i] = hook.clone();
            }
            None => {
                if file.hooks.len() >= MAX_HOOKS_PER_USER {
                    return Err(bad(format!("at most {MAX_HOOKS_PER_USER} hooks per user; remove one first")));
                }
                file.hooks.push(hook.clone());
            }
        }
        // Values typed now are plain text until sealed here; kept values are already sealed.
        let stored = file.hooks.iter_mut().find(|h| h.name == name).expect("just stored");
        hook_secrets::seal_hook(data, stored, !keep_secrets).map_err(VaultError::internal)?;
        let key = hook_secrets::read_key(data);
        let status = hook_secrets::status_of(&key, stored);
        Ok(view(stored, &status, base.as_deref()))
    })
}

/// Type in secret values for one of the caller's hooks (web page). `pairs` are `(header, value)`
/// in form order; an empty value keeps the stored one. Only names the hook declares or already has
/// are accepted. Returns the hook with its new status. Values are never returned.
pub fn set_secrets(data: &Path, token: &Token, name: &str, pairs: &[(String, String)]) -> Result<Value> {
    let r = set_secrets_inner(data, token, name, pairs);
    record(data, "hook.secret", token, code(&r));
    r
}

fn set_secrets_inner(data: &Path, token: &Token, name: &str, pairs: &[(String, String)]) -> Result<Value> {
    let who = gate(data, token, true)?;
    let owner = token.user.clone();
    hooks::update(data, &owner, who.created_at, |file| {
        for h in file.hooks.iter_mut() {
            h.owner = owner.clone();
        }
        let pos = file.hooks.iter().position(|h| h.name == name).ok_or_else(|| VaultError::not_found(format!("no hook named '{name}'")))?;
        let mut hook = file.hooks[pos].clone();
        let mut allowed: Vec<String> = hook.required_secrets.clone();
        let Action::Webhook { secret_headers, .. } = &hook.action;
        allowed.extend(secret_headers.keys().cloned());
        // Check every pair before sealing anything.
        let mut set: Vec<(String, String)> = Vec::new();
        for (header, value) in pairs {
            if value.is_empty() {
                continue;
            }
            let Some(known) = allowed.iter().find(|a| a.eq_ignore_ascii_case(header)) else {
                return Err(bad("that header is not one of this hook's secrets"));
            };
            if value.len() > MAX_VALUE {
                return Err(bad("a secret value is at most 4096 characters"));
            }
            hooks::header_ok(known, value).map_err(bad)?;
            set.push((known.clone(), value.clone()));
        }
        if set.is_empty() {
            return Err(bad("type at least one secret value"));
        }
        // Only the values typed now are sealed here; stored ones are left as they are.
        let key = hook_secrets::sealing_key(data).map_err(VaultError::internal)?;
        let Action::Webhook { secret_headers, .. } = &mut hook.action;
        for (k, v) in set {
            let sealed = hook_secrets::seal(&key, &owner, name, &k, &v).map_err(VaultError::internal)?;
            secret_headers.retain(|old, _| !old.eq_ignore_ascii_case(&k));
            secret_headers.insert(k, sealed);
        }
        let read = hook_secrets::read_key(data);
        let status = hook_secrets::status_of(&read, &hook);
        let out = view(&hook, &status, who.base.as_deref());
        file.hooks[pos] = hook;
        Ok(out)
    })
}

/// Remove one of the caller's hooks by name.
pub fn remove(data: &Path, token: &Token, name: &str) -> Result<Value> {
    let r = remove_inner(data, token, name);
    record(data, "hook.remove", token, code(&r));
    r
}

fn remove_inner(data: &Path, token: &Token, name: &str) -> Result<Value> {
    let who = gate(data, token, true)?;
    hooks::update(data, &token.user, who.created_at, |file| {
        let before = file.hooks.len();
        file.hooks.retain(|h| h.name != name);
        if file.hooks.len() == before {
            return Err(VaultError::not_found(format!("no hook named '{name}'")));
        }
        Ok(json!({ "removed": name }))
    })
}

/// Send one made-up change to one of the caller's hooks. Returns `{sent, http_status}` only.
pub fn test(data: &Path, token: &Token, name: &str) -> Result<Value> {
    let r = test_inner(data, token, name);
    record(data, "hook.test", token, code(&r));
    r
}

fn test_inner(data: &Path, token: &Token, name: &str) -> Result<Value> {
    let who = gate(data, token, true)?;
    let file = hooks::of_owner(data, &token.user).map_err(VaultError::internal)?;
    let mut hook = file.hooks.into_iter().find(|h| h.name == name).ok_or_else(|| VaultError::not_found(format!("no hook named '{name}'")))?;
    hook.owner = token.user.clone();
    hook.trusted = who.trusted;
    let key = hook_secrets::read_key(data);
    let hook = hook_secrets::open_hook(&key, hook).map_err(|s| bad(format!("this hook cannot be tested yet: {}", s.text())))?;
    rate_limit(&token.user)?;
    let sample = hooks::make_seen_sample(&hook);
    let outcome = run_async(async move { hooks::deliver(&hook, &[sample]).await });
    Ok(match outcome {
        Ok(status) => json!({ "sent": true, "http_status": status }),
        Err(f) => json!({ "sent": false, "http_status": f.status }),
    })
}

/// Test sends: one per 10 seconds and 10 per hour, per user (process memory).
static TESTS: Mutex<BTreeMap<String, VecDeque<Instant>>> = Mutex::new(BTreeMap::new());

fn rate_limit(user: &str) -> Result<()> {
    let now = Instant::now();
    let hour = Duration::from_secs(3600);
    let mut all = TESTS.lock().unwrap_or_else(|e| e.into_inner());
    let q = all.entry(user.to_string()).or_default();
    while q.front().is_some_and(|t| now.duration_since(*t) >= hour) {
        q.pop_front();
    }
    if let Some(last) = q.back() {
        let wait = Duration::from_secs(10).saturating_sub(now.duration_since(*last));
        if !wait.is_zero() {
            return Err(VaultError::rate_limited(wait.as_secs().max(1), "a test can be sent once every 10 seconds"));
        }
    }
    if q.len() >= 10 {
        let wait = q.front().map_or(hour, |t| hour.saturating_sub(now.duration_since(*t)));
        return Err(VaultError::rate_limited(wait.as_secs().max(1), "at most 10 test sends per hour"));
    }
    q.push_back(now);
    Ok(())
}

/// Run a future to completion from sync code, on its own thread and runtime (works inside or
/// outside a tokio runtime).
fn run_async<T: Send>(f: impl Future<Output = T> + Send) -> T {
    std::thread::scope(|s| {
        s.spawn(move || tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime").block_on(f))
            .join()
            .unwrap_or_else(|_| panic!("hook test thread failed"))
    })
}

/// Check a spec and turn it into a hook. The flag is true when the secret headers were left out.
fn build(s: Spec, owner: &str, trusted: bool) -> Result<(Hook, bool)> {
    if !hooks::name_ok(&s.name) {
        return Err(bad("name must be 1 to 64 letters, digits, '.', '_' or '-'"));
    }
    if s.folders.is_empty() || s.folders.len() > 20 {
        return Err(bad("folders: give 1 to 20 folder paths ('' for everything)"));
    }
    let folders: Vec<String> = s.folders.iter().map(|f| f.trim().trim_matches('/').to_string()).collect();
    if !folders.iter().all(|f| hooks::folder_ok(f)) {
        return Err(bad("folders must be paths inside the notes, without '.' or '..' parts"));
    }
    if s.pattern.as_deref().is_some_and(|p| p.len() > 200) {
        return Err(bad("match is at most 200 characters"));
    }
    if s.skip_users.len() > 20 || s.skip_users.iter().any(|u| u.len() > 64) {
        return Err(bad("skip_users: at most 20 names of 64 characters"));
    }
    let debounce = s.debounce_secs.unwrap_or(60);
    if !trusted && debounce < MIN_DEBOUNCE_SECS {
        return Err(bad(format!("debounce_secs must be at least {MIN_DEBOUNCE_SECS}")));
    }
    let max = s.max_per_hour.unwrap_or(20);
    if max == 0 || (!trusted && max > MAX_PER_HOUR) {
        return Err(bad(format!("max_per_hour must be from 1 to {MAX_PER_HOUR}")));
    }
    validate_url(&s.url, trusted)?;
    let headers = check_headers(&s.headers)?;
    let (secret_headers, keep) = match &s.secret_headers {
        Some(m) => (check_headers(m)?, false),
        None => (BTreeMap::new(), true),
    };
    if s.required_secrets.len() > 20 {
        return Err(bad("at most 20 required secrets"));
    }
    for r in &s.required_secrets {
        hooks::header_ok(r, "").map_err(bad)?;
    }
    let body = match s.body {
        None => None,
        Some(v) => {
            if v.to_string().len() > MAX_BODY_TEXT {
                return Err(bad("body is at most 8 KB"));
            }
            Some(toml::Value::try_from(v).map_err(|_| bad("body is not a shape that can be stored (no null values)"))?)
        }
    };
    let hook = Hook {
        name: s.name,
        owner: owner.to_string(),
        trusted,
        folders,
        events: s.events,
        pattern: s.pattern.filter(|p| !p.is_empty()),
        skip_users: s.skip_users,
        debounce_secs: debounce,
        max_per_hour: max,
        required_secrets: s.required_secrets,
        action: Action::Webhook { url: s.url, headers, secret_headers, body },
    };
    hooks::check(&hook).map_err(bad)?;
    Ok((hook, keep))
}

fn validate_url(url: &str, trusted: bool) -> Result<()> {
    if url.len() > 2048 {
        return Err(bad("url is at most 2048 characters"));
    }
    let uri: hyper::Uri = url.parse().map_err(|_| bad("url is not a valid address"))?;
    if !matches!(uri.scheme_str(), Some("https") | Some("http")) {
        return Err(bad("url must start with https:// or http://"));
    }
    let auth = uri.authority().map(|a| a.as_str()).unwrap_or("");
    if auth.is_empty() || auth.contains('@') {
        return Err(bad("url needs a host and must not carry a user name or password"));
    }
    if !trusted && hooks::host_refused(uri.host().unwrap_or("")) {
        return Err(bad("this address is not allowed: private, local and link-local addresses need an admin"));
    }
    Ok(())
}

fn check_headers(m: &BTreeMap<String, String>) -> Result<BTreeMap<String, String>> {
    if m.len() > 20 {
        return Err(bad("at most 20 headers"));
    }
    for (k, v) in m {
        if v.len() > MAX_VALUE {
            return Err(bad("header values are at most 4096 characters"));
        }
        hooks::header_ok(k, v).map_err(bad)?;
    }
    Ok(m.clone())
}

/// What the caller may see of a hook: secret header names only, its status and the secret link.
pub fn view(h: &Hook, status: &Status, base: Option<&str>) -> Value {
    let Action::Webhook { url, headers, secret_headers, body } = &h.action;
    json!({
        "name": h.name,
        "folders": h.folders,
        "events": h.events.iter().map(|k| k.name()).collect::<Vec<_>>(),
        "match": h.pattern,
        "skip_users": h.skip_users,
        "debounce_secs": h.debounce_secs,
        "max_per_hour": h.max_per_hour,
        "url": url,
        "headers": headers,
        "secret_header_names": secret_headers.keys().collect::<Vec<_>>(),
        "required_secrets": h.required_secrets,
        "status": status.json(),
        "secret_link": secret_link(base, &h.name),
        "body": body.as_ref().and_then(|b| serde_json::to_value(b).ok()),
    })
}

/// MCP tool definitions for the four operations (listed for every token).
pub fn tool_defs() -> Vec<Value> {
    let hook_schema = json!({
        "type": "object",
        "description": "One hook: name (unique for you), folders (paths in notes you can read; [\"\"] is everything), url (https or http), and optional events (created, updated, deleted, moved), match (glob on the path), skip_users, debounce_secs (default 60; at least 10), max_per_hour (default 20; at most 60), headers (object of plain header values), required_secrets (list of header names whose secret values the user types on the website; the hook does not send until they are set), secret_headers (object; only if the user has already given the values to you; prefer required_secrets), body (JSON template, see docs/HOOKS.md). Private, loopback and link-local addresses are refused unless the user is an admin.",
        "additionalProperties": false
    });
    vec![
        json!({
            "name": "list_hooks",
            "description": "List the hooks you set, with each one's status (ready, missing secrets, or locked) and secret_link. Secret values are never shown, only their names. If a hook is missing secrets, give the user its secret_link and ask them to type the values there. Never ask the user for a secret in this chat, and never type one into a tool. Needs a full-access token or the web session.",
            "inputSchema": { "type": "object", "properties": { "project": { "type": "string", "description": "Accepted and ignored." } }, "required": [] }
        }),
        json!({
            "name": "set_hook",
            "description": "Create or replace one of YOUR hooks by name. The hook is told only about notes you can read. Its webhook is called with a JSON body listing the changes (note contents are never sent). If the hook lists required_secrets, the reply has secret_link: give that link to the user and tell them to type the secret values there. Do not ask for them in chat. Needs a readwrite full-access token or the web session.",
            "inputSchema": { "type": "object", "properties": { "hook": hook_schema, "project": { "type": "string", "description": "Accepted and ignored." } }, "required": ["hook"] }
        }),
        json!({
            "name": "remove_hook",
            "description": "Remove one of YOUR hooks by name. Needs a readwrite full-access token or the web session.",
            "inputSchema": { "type": "object", "properties": { "name": { "type": "string", "description": "Hook name, as listed by list_hooks." }, "project": { "type": "string", "description": "Accepted and ignored." } }, "required": ["name"] }
        }),
        json!({
            "name": "test_hook",
            "description": "Send one made-up change to one of YOUR hooks now and report only whether it was sent and the HTTP status. The hook must be ready (no missing secrets). Rate limited (one every 10 seconds, 10 an hour). Needs a readwrite full-access token or the web session.",
            "inputSchema": { "type": "object", "properties": { "name": { "type": "string", "description": "Hook name." }, "project": { "type": "string", "description": "Accepted and ignored." } }, "required": ["name"] }
        }),
    ]
}
