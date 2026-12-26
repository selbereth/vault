//! Change hooks (docs/HOOKS.md): what is matched, what is sent, and delivery through the server.
use std::{
    fs,
    path::PathBuf,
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
use vault::{api, config::hash_token, hooks, http, peer::limits::SystemClock};

use crate::common::{seed, test_root};

const SAM: &str = "hooks-sam-token-0123456789-abcdef";
const NICK: &str = "hooks-nick-token-0123456789-abcdef";

/// sam (admin) and nick; nick shared `nick/out` with sam, `nick/diary.md` with nobody.
fn dir(name: &str) -> PathBuf {
    let d = test_root().join(format!("hk-{name}"));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("notes")).unwrap();
    let cfg = format!(
        r#"
[[users]]
name = "sam"
role = "admin"
grants = [{{ folder = "", access = "readwrite" }}]

[[users]]
name = "nick"
grants = [{{ folder = "nick", access = "readwrite" }}]

[[tokens]]
label = "sam"
user = "sam"
sha256 = "{}"

[[tokens]]
label = "nick"
user = "nick"
sha256 = "{}"
"#,
        hash_token(SAM),
        hash_token(NICK)
    );
    fs::write(d.join("vault.toml"), cfg).unwrap();
    fs::write(
        d.join("user-shares.toml"),
        "[[share]]\nid = \"us_hooktest0001\"\nowner = \"nick\"\npath = \"nick/out\"\ngrantee = \"sam\"\naccess = \"readwrite\"\ncreated_at = 1\n",
    )
    .unwrap();
    seed(&d, "nick/out/keep.md", "x\n");
    d
}

type Got = mpsc::UnboundedReceiver<(HeaderMap, Value)>;

/// A local receiver that answers 503 to the first `fail` calls.
async fn receiver(fail: usize) -> (String, Got) {
    let (tx, rx) = mpsc::unbounded_channel();
    let calls = Arc::new(AtomicUsize::new(0));
    let app = Router::new().route(
        "/hook",
        post(move |h: HeaderMap, body: String| async move {
            let _ = tx.send((h, serde_json::from_str(&body).unwrap_or(Value::Null)));
            if calls.fetch_add(1, Ordering::SeqCst) < fail { StatusCode::SERVICE_UNAVAILABLE } else { StatusCode::OK }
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
    fn start(d: &std::path::Path) -> Srv {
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

async fn next(rx: &mut Got) -> (HeaderMap, Value) {
    tokio::time::timeout(Duration::from_secs(5), rx.recv()).await.expect("no webhook call").unwrap()
}

async fn silent(rx: &mut Got) {
    let got = tokio::time::timeout(Duration::from_millis(1500), rx.recv()).await;
    assert!(got.is_err(), "unexpected call: {got:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_shared_folder_reports_new_mail_as_the_owner_sees_it() {
    let d = dir("mail");
    let (url, mut rx) = receiver(0).await;
    fs::create_dir_all(d.join("hooks")).unwrap();
    fs::write(d.join("hooks/mail.headers"), "# token\nAuthorization: Bearer s3cret\n").unwrap();
    fs::write(
        d.join("hooks.toml"),
        format!(
            r#"
[[hook]]
name = "mail"
owner = "sam"
folders = ["nick/out"]
events = ["created"]
skip_users = ["sam"]
debounce_secs = 1
[hook.action]
type = "webhook"
url = "{url}"
headers = {{ x-version = "7" }}
secret_headers_file = "hooks/mail.headers"
body = {{ text = "New mail: {{paths}}", n = "{{count}}" }}
"#
        ),
    )
    .unwrap();
    let srv = Srv::start(&d);
    // Two new notes inside the window make one call; the edit of an old one is not "created".
    srv.op(NICK, "write", json!({"path": "nick/out/a.md", "content": "private words"}));
    srv.op(NICK, "write", json!({"path": "nick/out/b.md", "content": "more"}));
    srv.op(NICK, "write", json!({"path": "nick/out/keep.md", "content": "y", "append": true}));
    let (h, body) = next(&mut rx).await;
    assert_eq!(body, json!({"text": "New mail: @nick/out/a.md, @nick/out/b.md", "n": "2"}));
    assert_eq!(h["authorization"], "Bearer s3cret");
    assert_eq!(h["x-version"], "7");
    assert_eq!(h["content-type"], "application/json");
    // The owner's own changes are skipped.
    srv.op(SAM, "write", json!({"path": "@nick/out/mine.md", "content": "reply"}));
    silent(&mut rx).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn moves_privacy_and_retries() {
    let d = dir("move");
    let (url, mut rx) = receiver(1).await;
    fs::write(
        d.join("hooks.toml"),
        format!("[[hook]]\nname = \"all\"\nowner = \"sam\"\nfolders = [\"\"]\ndebounce_secs = 0\n[hook.action]\ntype = \"webhook\"\nurl = \"{url}\"\n"),
    )
    .unwrap();
    let srv = Srv::start(&d);
    // nick's unshared note: sam's hook over everything must not hear of it.
    srv.op(NICK, "write", json!({"path": "nick/diary.md", "content": "secret"}));
    silent(&mut rx).await;
    // Moving it into the share: a new note, and no trace of where it came from. The first
    // call gets 503 and is sent again.
    srv.op(NICK, "move", json!({"path": "nick/diary.md", "to": "nick/out/d.md"}));
    let want = json!({"hook": "all", "changes": [{"event": "created", "path": "@nick/out/d.md", "actor": "nick"}]});
    assert_eq!(next(&mut rx).await.1, want);
    assert_eq!(next(&mut rx).await.1, want);
    srv.op(NICK, "move", json!({"path": "nick/out/d.md", "to": "nick/diary.md"}));
    assert_eq!(next(&mut rx).await.1["changes"], json!([{"event": "deleted", "path": "@nick/out/d.md", "actor": "nick"}]));
}

#[test]
fn bad_files_are_refused_and_no_file_means_no_hooks() {
    let d = dir("load");
    assert!(hooks::load(&d).unwrap().is_empty());
    let action = "[hook.action]\ntype = \"webhook\"\nurl = \"https://x\"\n";
    for bad in [
        format!("[[hook]]\nname = \"a\"\nowner = \"sam\"\nfolders = []\n{action}"),
        format!("[[hook]]\nname = \"a\"\nowner = \"sam\"\nfolders = [\"x\"]\nfoldres = 1\n{action}"),
        "[[hook]]\nname = \"a\"\nowner = \"sam\"\nfolders = [\"x\"]\n[hook.action]\ntype = \"webhook\"\nurl = \"ftp://x\"\n".to_string(),
    ] {
        fs::write(d.join("hooks.toml"), &bad).unwrap();
        assert!(hooks::load(&d).is_err(), "{bad}");
    }
}

#[test]
fn a_note_name_cannot_add_placeholders() {
    let seen = hooks::Seen { kind: hooks::Kind::Created, path: "x/{actors}.md".into(), from: None, actor: "nick".into() };
    let t: toml::Value = toml::Value::String("{paths}".into());
    assert_eq!(hooks::render(Some(&t), "h", &[seen]), json!("x/{actors}.md"));
}
