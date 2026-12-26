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

const MORGAN: &str = "hooks-morgan-token-0123456789-abcdef";
const QUINN: &str = "hooks-quinn-token-0123456789-abcdef";

/// morgan (admin) and quinn; quinn shared `quinn/out` with morgan, `quinn/diary.md` with nobody.
fn dir(name: &str) -> PathBuf {
    let d = test_root().join(format!("hk-{name}"));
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
        "[[share]]\nid = \"us_hooktest0001\"\nowner = \"quinn\"\npath = \"quinn/out\"\ngrantee = \"morgan\"\naccess = \"readwrite\"\ncreated_at = 1\n",
    )
    .unwrap();
    seed(&d, "quinn/out/keep.md", "x\n");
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
owner = "morgan"
folders = ["quinn/out"]
events = ["created"]
skip_users = ["morgan"]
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
    srv.op(QUINN, "write", json!({"path": "quinn/out/a.md", "content": "private words"}));
    srv.op(QUINN, "write", json!({"path": "quinn/out/b.md", "content": "more"}));
    srv.op(QUINN, "write", json!({"path": "quinn/out/keep.md", "content": "y", "append": true}));
    let (h, body) = next(&mut rx).await;
    assert_eq!(body, json!({"text": "New mail: @quinn/out/a.md, @quinn/out/b.md", "n": "2"}));
    assert_eq!(h["authorization"], "Bearer s3cret");
    assert_eq!(h["x-version"], "7");
    assert_eq!(h["content-type"], "application/json");
    // The owner's own changes are skipped.
    srv.op(MORGAN, "write", json!({"path": "@quinn/out/mine.md", "content": "reply"}));
    silent(&mut rx).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn moves_privacy_and_retries() {
    let d = dir("move");
    let (url, mut rx) = receiver(1).await;
    fs::write(
        d.join("hooks.toml"),
        format!("[[hook]]\nname = \"all\"\nowner = \"morgan\"\nfolders = [\"\"]\ndebounce_secs = 0\n[hook.action]\ntype = \"webhook\"\nurl = \"{url}\"\n"),
    )
    .unwrap();
    let srv = Srv::start(&d);
    // quinn's unshared note: morgan's hook over everything must not hear of it.
    srv.op(QUINN, "write", json!({"path": "quinn/diary.md", "content": "secret"}));
    silent(&mut rx).await;
    // Moving it into the share: a new note, and no trace of where it came from. The first
    // call gets 503 and is sent again.
    srv.op(QUINN, "move", json!({"path": "quinn/diary.md", "to": "quinn/out/d.md"}));
    let want = json!({"hook": "all", "changes": [{"event": "created", "path": "@quinn/out/d.md", "actor": "quinn"}]});
    assert_eq!(next(&mut rx).await.1, want);
    assert_eq!(next(&mut rx).await.1, want);
    srv.op(QUINN, "move", json!({"path": "quinn/out/d.md", "to": "quinn/diary.md"}));
    assert_eq!(next(&mut rx).await.1["changes"], json!([{"event": "deleted", "path": "@quinn/out/d.md", "actor": "quinn"}]));
}

#[test]
fn bad_files_are_skipped_and_no_file_means_no_hooks() {
    let d = dir("load");
    assert!(hooks::load(&d).unwrap().is_empty());
    let action = "[hook.action]\ntype = \"webhook\"\nurl = \"https://x\"\n";
    fs::create_dir_all(d.join("hooks")).unwrap();
    for bad in [
        format!("[[hook]]\nname = \"a\"\nfolders = []\n{action}"),
        format!("[[hook]]\nname = \"a\"\nfolders = [\"x\"]\nfoldres = 1\n{action}"),
        // an owner inside the file is refused: the file name is the owner
        format!("[[hook]]\nname = \"a\"\nowner = \"morgan\"\nfolders = [\"x\"]\n{action}"),
        "[[hook]]\nname = \"a\"\nfolders = [\"x\"]\n[hook.action]\ntype = \"webhook\"\nurl = \"ftp://x\"\n".to_string(),
    ] {
        fs::write(d.join("hooks/morgan.toml"), &bad).unwrap();
        assert!(hooks::load(&d).unwrap().is_empty(), "{bad}");
    }
}

#[test]
fn a_note_name_cannot_add_placeholders() {
    let seen = hooks::Seen { kind: hooks::Kind::Created, path: "x/{actors}.md".into(), from: None, actor: "quinn".into() };
    let t: toml::Value = toml::Value::String("{paths}".into());
    assert_eq!(hooks::render(Some(&t), "h", &[seen]), json!("x/{actors}.md"));
}
