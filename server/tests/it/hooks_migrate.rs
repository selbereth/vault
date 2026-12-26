//! Startup migration of a legacy `hooks.toml` into the per-user files (docs/HOOKS.md): each owner's
//! file gets only that owner's hook, the secret header is sealed in it (no plain copy), the
//! migration is idempotent, and both hooks still deliver with their own secret.

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

use axum::{
    http::{HeaderMap, StatusCode},
    routing::post,
    Router,
};
use serde_json::{json, Value};
use tokio::sync::mpsc;
use vault::{api, config::hash_token, hook_secrets::PREFIX, hooks, http, peer::limits::SystemClock};

use crate::common::test_root;

const MORGAN: &str = "migrate-morgan-token-0123456789-abcdef";
const QUINN: &str = "migrate-quinn-token-0123456789-abcdef";
/// The plain secrets, as they stand in the old `secret_headers_file`s.
const MORGAN_SECRET: &str = "morgan-inbox-bearer-7f3a9c";
const QUINN_SECRET: &str = "quinn-inbox-bearer-2b8d1e";

/// morgan (admin, reads quinn's shared folder) and quinn (admin, owns quinn/mail/inbox).
fn dir() -> PathBuf {
    let d = test_root().join("hk-migrate");
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("notes")).unwrap();
    let cfg = format!(
        r#"
[[users]]
name = "morgan"
role = "admin"
grants = [{{ folder = "", access = "readwrite" }}]

[[users]]
name = "quinn"
role = "admin"
grants = [{{ folder = "quinn", access = "readwrite" }}]

[[tokens]]
label = "morgan"
user = "morgan"
sha256 = "{}"

[[tokens]]
label = "quinn"
user = "quinn"
sha256 = "{}"
"#,
        hash_token(MORGAN),
        hash_token(QUINN)
    );
    fs::write(d.join("vault.toml"), cfg).unwrap();
    fs::create_dir_all(d.join("user-shares")).unwrap();
    fs::write(
        d.join("user-shares").join("quinn.toml"),
        "[[share]]\nid = \"us_migrate0001\"\nowner = \"quinn\"\npath = \"quinn/projects/shared/to-morgan\"\ngrantee = \"morgan\"\naccess = \"read\"\ncreated_at = 1\n",
    )
    .unwrap();
    fs::create_dir_all(d.join("hooks")).unwrap();
    fs::write(d.join("hooks").join("mail-from-quinn.headers"), format!("# morgan's inbox\nAuthorization: Bearer {MORGAN_SECRET}\n")).unwrap();
    fs::write(d.join("hooks").join("quinn-inbox.headers"), format!("Authorization: Bearer {QUINN_SECRET}\n")).unwrap();
    d
}

/// The old single file, with both hooks pointing at one local receiver.
fn legacy(url: &str) -> String {
    format!(
        r#"
[[hook]]
name = "mail-from-quinn"
owner = "morgan"
folders = ["quinn/projects/shared/to-morgan", "morgan/mail/inbox"]
events = ["created"]
debounce_secs = 0
[hook.action]
type = "webhook"
url = "{url}"
secret_headers_file = "hooks/mail-from-quinn.headers"

[[hook]]
name = "quinn-inbox"
owner = "quinn"
folders = ["quinn/mail/inbox"]
events = ["created"]
debounce_secs = 0
[hook.action]
type = "webhook"
url = "{url}"
secret_headers_file = "hooks/quinn-inbox.headers"
"#
    )
}

type Got = mpsc::UnboundedReceiver<(HeaderMap, Value)>;

/// A local receiver that accepts every call.
async fn receiver() -> (String, Got) {
    let (tx, rx) = mpsc::unbounded_channel();
    let calls = Arc::new(AtomicUsize::new(0));
    let app = Router::new().route(
        "/hook",
        post(move |h: HeaderMap, body: String| async move {
            calls.fetch_add(1, Ordering::SeqCst);
            let _ = tx.send((h, serde_json::from_str(&body).unwrap_or(Value::Null)));
            StatusCode::OK
        }),
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/hook", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (url, rx)
}

struct Srv {
    state: Arc<http::AppState>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Srv {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Srv {
    fn start(d: &Path) -> Srv {
        let (_, state) = http::app_with_state(d, Arc::new(SystemClock)).unwrap();
        let task = hooks::spawn(state.clone(), vec![Duration::from_millis(20); 2]);
        Srv { state, task }
    }

    fn op(&self, bearer: &str, op: &str, args: Value) -> Value {
        let token = self.state.config().authenticate(bearer).unwrap();
        let a = api::parse_body(args.to_string().as_bytes()).unwrap();
        api::dispatch(&self.state.store, &token, op, &a).unwrap_or_else(|e| panic!("{op} {args}: {e}"))
    }
}

/// The hook names in a user's own file, and the file's text.
fn file_of(d: &Path, owner: &str) -> (Vec<String>, String) {
    let text = fs::read_to_string(hooks::user_file(d, owner)).unwrap();
    let f = hooks::of_owner(d, owner).unwrap();
    (f.hooks.iter().map(|h| h.name.clone()).collect(), text)
}

#[tokio::test(flavor = "multi_thread")]
async fn startup_migration_splits_hooks_per_user_and_both_still_deliver() {
    let d = dir();
    let (url, mut rx) = receiver().await;
    fs::write(d.join("hooks.toml"), legacy(&url)).unwrap();

    // The startup step (main.rs serve) runs this before the server starts.
    assert_eq!(hooks::migrate(&d).unwrap(), 2);
    assert!(!d.join("hooks.toml").exists(), "the old file is renamed");
    assert!(
        fs::read_dir(&d).unwrap().flatten().any(|e| e.file_name().to_string_lossy().starts_with("hooks.toml.migrated-")),
        "the renamed backup is kept"
    );

    // Each file holds only its owner's hook.
    let (morgan_hooks, morgan_text) = file_of(&d, "morgan");
    let (quinn_hooks, quinn_text) = file_of(&d, "quinn");
    assert_eq!(morgan_hooks, vec!["mail-from-quinn".to_string()]);
    assert_eq!(quinn_hooks, vec!["quinn-inbox".to_string()]);
    assert!(!morgan_text.contains("quinn-inbox") && !quinn_text.contains("mail-from-quinn"), "no other user's hook");

    // Each secret is sealed in its owner's file, and only there.
    for (text, own, other) in [(&morgan_text, MORGAN_SECRET, QUINN_SECRET), (&quinn_text, QUINN_SECRET, MORGAN_SECRET)] {
        assert!(!text.contains(own), "no plain secret in the user file");
        assert!(!text.contains(other), "the other user's secret is not in this file");
        assert!(text.contains(PREFIX), "the secret header is sealed ({PREFIX})");
    }
    let mut secrets: BTreeMap<String, String> = BTreeMap::new();
    for owner in ["morgan", "quinn"] {
        for h in hooks::of_owner(&d, owner).unwrap().hooks {
            if let hooks::Action::Webhook { secret_headers, .. } = &h.action {
                for (k, v) in secret_headers {
                    assert!(v.starts_with(PREFIX), "{owner}/{} {k} is sealed", h.name);
                    secrets.insert(h.name.clone(), k.clone());
                }
            }
        }
    }
    assert_eq!(secrets.len(), 2, "each hook has its own secret header");

    // A second run changes nothing.
    assert_eq!(hooks::migrate(&d).unwrap(), 0);
    assert_eq!(file_of(&d, "morgan").0, vec!["mail-from-quinn".to_string()]);
    assert_eq!(file_of(&d, "quinn").0, vec!["quinn-inbox".to_string()]);

    // Both hooks still deliver, each with its own secret.
    let srv = Srv::start(&d);
    srv.op(QUINN, "write", json!({"path": "quinn/projects/shared/to-morgan/plan.md", "content": "for morgan"}));
    srv.op(QUINN, "write", json!({"path": "quinn/mail/inbox/note.md", "content": "for quinn's inbox"}));
    let mut seen: BTreeMap<String, String> = BTreeMap::new();
    while seen.len() < 2 {
        let (h, body) = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("a hook did not deliver")
            .unwrap();
        let name = body["hook"].as_str().unwrap_or_default().to_string();
        seen.insert(name, h["authorization"].to_str().unwrap_or_default().to_string());
    }
    assert_eq!(seen.get("mail-from-quinn").map(String::as_str), Some(format!("Bearer {MORGAN_SECRET}").as_str()));
    assert_eq!(seen.get("quinn-inbox").map(String::as_str), Some(format!("Bearer {QUINN_SECRET}").as_str()));
    drop(srv);

    // Delivery did not write any plain copy back.
    assert!(!fs::read_to_string(hooks::user_file(&d, "morgan")).unwrap().contains(MORGAN_SECRET));
    assert!(!fs::read_to_string(hooks::user_file(&d, "quinn")).unwrap().contains(QUINN_SECRET));
    fs::remove_dir_all(&d).ok();
}
