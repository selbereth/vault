//! S34: mail by share. Alice shares a `to-quinn` folder in her home with quinn; quinn reads it at
//! `@alice/to-quinn/...`, cannot write there, and a third user cannot read it.
use crate::common;

use std::fs;

use axum::{
    body::Body,
    http::{header, Request, StatusCode},
    Router,
};
use common::{seed, test_root};
use serde_json::{json, Value};
use tower::ServiceExt;
use vault::config::hash_token;

const QUINN: &str = "quinn-mail-sharing-token-0001";
const ALICE: &str = "alice-mail-sharing-token-0001";
const ANN: &str = "ann-mail-sharing-token-0001";
const MORGAN: &str = "morgan-mail-sharing-admin-0001";

fn fixture(name: &str) -> Router {
    let dir = test_root().join(format!("s34-{name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("notes")).unwrap();
    let cfg = format!(
        r#"
[[users]]
name = "morgan"
role = "admin"
grants = [{{ folder = "", access = "readwrite" }}]

[[users]]
name = "quinn"
grants = [{{ folder = "quinn", access = "readwrite" }}]

[[users]]
name = "alice"
grants = [{{ folder = "alice", access = "readwrite" }}]

[[users]]
name = "ann"
grants = [{{ folder = "ann", access = "readwrite" }}]

[[tokens]]
label = "morgan"
user = "morgan"
sha256 = "{s}"
grants = [{{ folder = "", access = "readwrite" }}]

[[tokens]]
label = "quinn"
user = "quinn"
sha256 = "{n}"
grants = [{{ folder = "quinn", access = "readwrite" }}]

[[tokens]]
label = "alice"
user = "alice"
sha256 = "{al}"
grants = [{{ folder = "alice", access = "readwrite" }}]

[[tokens]]
label = "ann"
user = "ann"
sha256 = "{a}"
grants = [{{ folder = "ann", access = "readwrite" }}]
"#,
        s = hash_token(MORGAN),
        n = hash_token(QUINN),
        a = hash_token(ANN),
        al = hash_token(ALICE),
    );
    fs::write(dir.join("vault.toml"), cfg).unwrap();
    seed(&dir, "alice/to-quinn/hello.md", "mail for quinn\n");
    seed(&dir, "alice/private/diary.md", "alice diary\n");
    vault::http::app(&dir).unwrap()
}

async fn rpc(app: &Router, token: &str, msg: Value) -> Value {
    let req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::from(msg.to_string()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

async fn tool(app: &Router, token: &str, name: &str, args: Value) -> (bool, Value) {
    let v = rpc(app, token, json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":name,"arguments":args}})).await;
    let r = &v["result"];
    assert!(r.is_object(), "protocol error: {v}");
    let text = r["content"][0]["text"].as_str().unwrap();
    (r["isError"].as_bool().unwrap(), serde_json::from_str(text).unwrap_or(Value::String(text.to_string())))
}

#[tokio::test]
async fn mail_folder_shared_with_one_person_reads_only_for_that_person() {
    let app = fixture("mail");
    let (err, r) = tool(&app, ALICE, "share_with", json!({"path": "alice/to-quinn", "with": "quinn"})).await;
    assert!(!err, "{r}");

    // Bob reads the mail at @alice/to-quinn/...
    let (err, r) = tool(&app, QUINN, "read", json!({"path": "@alice/to-quinn/hello.md"})).await;
    assert!(!err, "{r}");
    assert!(r.to_string().contains("mail for quinn"), "{r}");
    let (_, m) = tool(&app, QUINN, "shared_with_me", json!({})).await;
    assert!(m.to_string().contains("@alice/to-quinn"), "{m}");

    // Read-only: quinn cannot write, edit or delete there, and nothing changed on disk.
    let (err, r) = tool(&app, QUINN, "write", json!({"path": "@alice/to-quinn/reply.md", "content": "hi\n"})).await;
    assert!(err, "quinn must not write into alice's folder: {r}");
    let (err, r) = tool(&app, QUINN, "write", json!({"path": "@alice/to-quinn/hello.md", "content": "changed\n"})).await;
    assert!(err, "{r}");
    let (err, r) = tool(&app, QUINN, "delete", json!({"path": "@alice/to-quinn/hello.md"})).await;
    assert!(err, "{r}");
    let (err, r) = tool(&app, ALICE, "read", json!({"path": "alice/to-quinn/hello.md"})).await;
    assert!(!err && r.to_string().contains("mail for quinn"), "{r}");
    let (err, r) = tool(&app, ALICE, "read", json!({"path": "alice/to-quinn/reply.md"})).await;
    assert!(err, "no reply file may exist: {r}");

    // The rest of alice's home stays closed to quinn.
    for p in ["@alice/private/diary.md", "alice/to-quinn/hello.md", "alice/private/diary.md"] {
        let (err, r) = tool(&app, QUINN, "read", json!({"path": p})).await;
        assert!(err || !r.to_string().contains("alice diary"), "{p}: {r}");
        if p.starts_with("alice/to-quinn") {
            assert!(err, "quinn has no direct grant on alice's home: {r}");
        }
    }

    // A third user cannot read it, by mount path or by direct path.
    for p in ["@alice/to-quinn/hello.md", "alice/to-quinn/hello.md"] {
        let (err, r) = tool(&app, ANN, "read", json!({"path": p})).await;
        assert!(err, "{p}: {r}");
        assert!(!r.to_string().contains("mail for quinn"), "{p}: {r}");
    }
    let (_, m) = tool(&app, ANN, "shared_with_me", json!({})).await;
    assert!(m["shared"].as_array().unwrap().is_empty(), "{m}");
}
