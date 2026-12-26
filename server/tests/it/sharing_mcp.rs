//! S21: MCP tools share_with, list_shares, revoke_share, shared_with_me for normal users.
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

const QUINN: &str = "quinn-mcp-sharing-token-0001";
const ANN: &str = "ann-mcp-sharing-token-0001";
const MORGAN: &str = "morgan-mcp-sharing-admin-0001";

fn fixture(name: &str) -> Router {
    let dir = test_root().join(format!("s21-{name}"));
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
label = "ann"
user = "ann"
sha256 = "{a}"
grants = [{{ folder = "ann", access = "readwrite" }}]
"#,
        s = hash_token(MORGAN),
        n = hash_token(QUINN),
        a = hash_token(ANN),
    );
    fs::write(dir.join("vault.toml"), cfg).unwrap();
    seed(&dir, "quinn/plans/a.md", "plan a\n");
    seed(&dir, "ann/own.md", "ann\n");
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

async fn names(app: &Router, token: &str) -> Vec<String> {
    let v = rpc(app, token, json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})).await;
    v["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap().to_string()).collect()
}

async fn tool(app: &Router, token: &str, name: &str, args: Value) -> (bool, Value) {
    let v = rpc(app, token, json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":name,"arguments":args}})).await;
    let r = &v["result"];
    assert!(r.is_object(), "protocol error: {v}");
    let text = r["content"][0]["text"].as_str().unwrap();
    (r["isError"].as_bool().unwrap(), serde_json::from_str(text).unwrap_or(Value::String(text.to_string())))
}

#[tokio::test]
async fn tools_list_has_four_share_tools_and_old_ones() {
    let app = fixture("list");
    for token in [QUINN, MORGAN] {
        let n = names(&app, token).await;
        for t in ["share_with", "list_shares", "revoke_share", "shared_with_me", "share_create", "share_list", "share_revoke"] {
            assert!(n.iter().any(|x| x == t), "missing {t}");
        }
    }
}

#[tokio::test]
async fn owner_shares_lists_recipient_sees_revoke_removes() {
    let app = fixture("cycle");
    let (err, r) = tool(&app, QUINN, "share_with", json!({"path":"quinn/plans/a.md","with":"ann"})).await;
    assert!(!err, "{r}");
    assert_eq!(r["kind"], "local");
    assert_eq!(r["access"], "read");
    let id = r["id"].as_str().unwrap().to_string();

    let (err, l) = tool(&app, QUINN, "list_shares", json!({})).await;
    assert!(!err, "{l}");
    assert!(l["shares"].as_array().unwrap().iter().any(|s| s["id"] == id.as_str() && s["revoked"] == false));

    let (err, m) = tool(&app, ANN, "shared_with_me", json!({})).await;
    assert!(!err, "{m}");
    let rows = m["shared"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["owner"], "quinn");
    assert_eq!(rows[0]["mount"], "@quinn/plans/a.md");

    let (err, rv) = tool(&app, QUINN, "revoke_share", json!({"id": id})).await;
    assert!(!err, "{rv}");
    assert_eq!(rv["revoked"], true);
    let (_, m) = tool(&app, ANN, "shared_with_me", json!({})).await;
    assert!(m["shared"].as_array().unwrap().is_empty());
    let (_, l) = tool(&app, QUINN, "list_shares", json!({})).await;
    assert!(l["shares"].as_array().unwrap().iter().all(|s| s["revoked"] == true));
}

#[tokio::test]
async fn non_owner_path_refused_with_message() {
    let app = fixture("nonowner");
    let (err, r) = tool(&app, ANN, "share_with", json!({"path":"quinn/plans/a.md","with":"ann"})).await;
    assert!(err);
    assert!(r.to_string().contains("own home"), "{r}");
}

#[tokio::test]
async fn public_returns_url() {
    let app = fixture("public");
    let (err, r) = tool(&app, QUINN, "share_with", json!({"path":"quinn/plans/a.md","with":"public","expires_in_days":3})).await;
    assert!(!err, "{r}");
    assert_eq!(r["kind"], "public");
    assert!(r["url"].as_str().unwrap().contains("share="), "{r}");
}

#[tokio::test]
async fn admin_cannot_use_tools_to_enter_a_home() {
    let app = fixture("admin");
    let (err, r) = tool(&app, MORGAN, "share_with", json!({"path":"quinn/plans/a.md","with":"morgan"})).await;
    assert!(err, "{r}");
    let (_, l) = tool(&app, QUINN, "list_shares", json!({})).await;
    assert!(l["shares"].as_array().unwrap().is_empty());
    let (_, m) = tool(&app, MORGAN, "shared_with_me", json!({})).await;
    assert!(m["shared"].as_array().unwrap().is_empty());
    // Another user's share id cannot be revoked by the admin.
    let (_, s) = tool(&app, QUINN, "share_with", json!({"path":"quinn/plans/a.md","with":"ann"})).await;
    let (err, _) = tool(&app, MORGAN, "revoke_share", json!({"id": s["id"]})).await;
    assert!(err);
}

#[tokio::test]
async fn old_share_tools_still_work() {
    let app = fixture("old");
    let (err, r) = tool(&app, QUINN, "share_create", json!({"path":"quinn/plans/a.md"})).await;
    assert!(!err, "{r}");
    let (err, l) = tool(&app, QUINN, "share_list", json!({})).await;
    assert!(!err, "{l}");
    assert_eq!(l["shares"].as_array().unwrap().len(), 1);
}
