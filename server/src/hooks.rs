//! Change hooks (docs/HOOKS.md): `<data>/hooks.toml` lists folders to watch and what to do when
//! notes in them change. The store reports every successful change; a background task matches it
//! against the hooks, groups changes for `debounce_secs`, and runs the hook's action.
//!
//! A hook has an `owner` and only ever learns of notes that user can read (private homes and
//! shares included). Note contents are never sent. Pending changes are kept in memory only.
//!
//! To add another kind of action, add a variant to [`Action`] and an arm in `deliver`.

use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper_util::{client::legacy::Client, rt::TokioExecutor};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::{sync::mpsc, time::Instant};

use crate::{
    config::{Config, Token},
    http::AppState,
    paths,
};

/// File name inside the data dir.
pub const FILE: &str = "hooks.toml";
/// Changes waiting for the dispatcher; more than this are dropped (and logged).
const QUEUE: usize = 4096;
const SEND_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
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

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default, rename = "hook")]
    hooks: Vec<Hook>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hook {
    pub name: String,
    /// The user whose read access limits what this hook is told about.
    pub owner: String,
    /// Folders (or single notes) to watch, as full paths from the notes root. `""` is everything.
    pub folders: Vec<String>,
    /// Which changes count. Empty: all.
    #[serde(default)]
    pub events: Vec<Kind>,
    /// Glob the note path must match, e.g. `*.md` or `**/to-sam/*`.
    #[serde(default, rename = "match")]
    pub pattern: Option<String>,
    /// Changes made by these users are ignored (stops a hook reacting to its own agent).
    #[serde(default)]
    pub skip_users: Vec<String>,
    /// Changes are collected this long after the first one, then sent together.
    #[serde(default = "default_debounce")]
    pub debounce_secs: u64,
    /// Calls per rolling hour; further changes wait.
    #[serde(default = "default_rate")]
    pub max_per_hour: u32,
    pub action: Action,
}

fn default_debounce() -> u64 {
    60
}

fn default_rate() -> u32 {
    20
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
pub enum Action {
    /// HTTP POST of a JSON body.
    Webhook {
        url: String,
        #[serde(default)]
        headers: BTreeMap<String, String>,
        /// File of `Name: value` lines (relative to the data dir) for tokens.
        #[serde(default)]
        secret_headers_file: Option<PathBuf>,
        /// JSON body template; see `render`. Absent: `{"hook", "changes"}`.
        #[serde(default)]
        body: Option<toml::Value>,
    },
}

/// Parse and check `hooks.toml`. A missing file means no hooks.
pub fn load(data_dir: &Path) -> Result<Vec<Hook>, String> {
    let text = match std::fs::read_to_string(data_dir.join(FILE)) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("{FILE}: {e}")),
    };
    let file: File = toml::from_str(&text).map_err(|e| format!("{FILE}: {e}"))?;
    let mut names = Vec::new();
    for h in &file.hooks {
        let fail = |m: &str| Err(format!("{FILE}: hook '{}': {m}", h.name));
        if h.name.is_empty() || names.contains(&h.name.as_str()) {
            return fail("name must be set and unique");
        }
        names.push(&h.name);
        if h.folders.is_empty() {
            return fail("folders must not be empty");
        }
        if h.max_per_hour == 0 {
            return fail("max_per_hour must be at least 1");
        }
        let Action::Webhook { url, .. } = &h.action;
        if !(url.starts_with("https://") || url.starts_with("http://")) {
            return fail("url must start with https:// or http://");
        }
    }
    Ok(file.hooks)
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

fn as_owner(cfg: &Config, principal: &Token, path: &str) -> String {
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

/// Why a delivery failed.
#[derive(Debug)]
pub struct Failure {
    pub message: String,
    /// Worth trying again (network, 429, 5xx).
    pub retry: bool,
    pub retry_after: Option<Duration>,
}

impl Failure {
    fn fatal(message: String) -> Failure {
        Failure { message, retry: false, retry_after: None }
    }
}

/// Run the hook's action once. Returns the HTTP status. Redirects are not followed.
pub async fn deliver(data_dir: &Path, hook: &Hook, changes: &[Seen]) -> Result<u16, Failure> {
    let Action::Webhook { url, headers, secret_headers_file, body } = &hook.action;
    let mut all: Vec<(String, String)> = headers.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    if let Some(file) = secret_headers_file {
        let text = std::fs::read_to_string(data_dir.join(file))
            .map_err(|e| Failure::fatal(format!("secret_headers_file {}: {e}", file.display())))?;
        for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
            // Never echo the line: it holds a secret.
            let (k, v) = line.split_once(':').ok_or_else(|| Failure::fatal("secret_headers_file: a line has no ':'".into()))?;
            all.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let mut req = hyper::Request::post(url.as_str());
    if !all.iter().any(|(k, _)| k.eq_ignore_ascii_case("content-type")) {
        req = req.header("content-type", "application/json");
    }
    for (k, v) in &all {
        req = req.header(k.as_str(), v.as_str());
    }
    let payload = render(body.as_ref(), &hook.name, changes).to_string();
    let req = req.body(Full::new(Bytes::from(payload))).map_err(|_| Failure::fatal("bad url or header".into()))?;

    let tls = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(crate::peer::client::tls_config_with_roots(webpki_roots()))
        .https_or_http()
        .enable_http1()
        .build();
    let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build(tls);
    let network = |message: String| Failure { message, retry: true, retry_after: None };
    let res = tokio::time::timeout(SEND_TIMEOUT, client.request(req))
        .await
        .map_err(|_| network("timed out".into()))?
        .map_err(|e| network(format!("request failed: {e}")))?;
    let status = res.status().as_u16();
    let retry_after = res.headers().get("retry-after").and_then(|v| v.to_str().ok()).and_then(|v| v.parse().ok()).map(Duration::from_secs);
    // Drain so the connection ends cleanly; the content is not used.
    let _ = tokio::time::timeout(SEND_TIMEOUT, res.into_body().collect()).await;
    match status {
        200..=299 => Ok(status),
        _ => Err(Failure { message: format!("HTTP {status}"), retry: status == 429 || status >= 500, retry_after }),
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

/// Connect the store to a dispatcher task. Call once, inside a tokio runtime.
pub fn spawn(state: Arc<AppState>, backoff: Vec<Duration>) -> tokio::task::JoinHandle<()> {
    let (tx, rx) = mpsc::channel::<Change>(QUEUE);
    state.store.on_change(Box::new(move |c| {
        if tx.try_send(c).is_err() {
            eprintln!("vault: hooks: queue full, a change was dropped");
        }
    }));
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
        // Read on each use, so editing the file needs no restart.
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
                    let batch = pending.entry(hook.name.clone()).or_insert_with(|| Batch { due, changes: BTreeMap::new() });
                    add(&mut batch.changes, seen);
                }
            }
        }
        let now = Instant::now();
        let ready: Vec<String> = pending.iter().filter(|(_, b)| b.due <= now).map(|(n, _)| n.clone()).collect();
        for name in ready {
            let Some(hook) = hooks.iter().find(|h| h.name == name) else {
                pending.remove(&name);
                continue;
            };
            let times = sent.entry(name.clone()).or_default();
            while times.front().is_some_and(|t| now.duration_since(*t) >= hour) {
                times.pop_front();
            }
            if times.len() >= hook.max_per_hour as usize {
                let free = times.front().map_or(now, |t| *t + hour);
                if let Some(b) = pending.get_mut(&name) {
                    b.due = free;
                }
                continue;
            }
            times.push_back(now);
            if let Some(batch) = pending.remove(&name) {
                let changes = batch.changes.into_values().collect();
                tokio::spawn(send_with_retries(state.data_dir.clone(), hook.clone(), changes, backoff.clone()));
            }
        }
    }
}

async fn send_with_retries(data_dir: PathBuf, hook: Hook, changes: Vec<Seen>, backoff: Arc<Vec<Duration>>) {
    let mut attempt = 0;
    loop {
        match deliver(&data_dir, &hook, &changes).await {
            Ok(status) => {
                println!("vault: hook '{}': sent {} change(s), HTTP {status}", hook.name, changes.len());
                return;
            }
            Err(f) => {
                let wait = backoff.get(attempt).copied().filter(|_| f.retry);
                let Some(wait) = wait else {
                    eprintln!("vault: hook '{}': gave up on {} change(s): {}", hook.name, changes.len(), f.message);
                    return;
                };
                attempt += 1;
                eprintln!("vault: hook '{}': {}, retrying", hook.name, f.message);
                tokio::time::sleep(f.retry_after.map_or(wait, |r| r.max(wait))).await;
            }
        }
    }
}
