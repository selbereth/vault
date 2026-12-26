//! S20: HTTP API ops `share_with`, `list_shares`, `revoke_share`, `shared_with_me`.
use crate::common;

use std::fs;

use axum::{body::Body, http::Request, Router};
use common::{seed, test_root};
use serde_json::{json, Value};
use tower::ServiceExt;
use vault::config::hash_token;

const QUINN: &str = "quinn-http-sharing-token-0001";
const ANN: &str = "ann-http-sharing-token-0001";
const MORGAN: &str = "morgan-http-sharing-admin-0001";

fn fixture(name: &str) -> Router {
    let dir = test_root().join(format!("s20-{name}"));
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
grants = [{{ folder = "", access = "readwrite" }}]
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

async fn api(app: &Router, token: &str, op: &str, body: Value) -> (u16, Value) {
    let req = Request::builder()
        .method("POST")
        .uri(format!("/api/{op}"))
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {token}"))
        .body(Body::from(body.to_string()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status().as_u16();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

#[tokio::test]
async fn owner_gets_200_and_full_cycle() {
    let app = fixture("cycle");
    let (st, r) = api(&app, QUINN, "share_with", json!({"path":"quinn/plans","with":"ann"})).await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["kind"], "local");
    assert_eq!(r["access"], "read");
    let id = r["id"].as_str().unwrap().to_string();

    let (st, l) = api(&app, QUINN, "list_shares", json!({})).await;
    assert_eq!(st, 200, "{l}");
    assert!(l["shares"].as_array().unwrap().iter().any(|s| s["id"] == id.as_str()));

    let (st, m) = api(&app, ANN, "shared_with_me", json!({})).await;
    assert_eq!(st, 200, "{m}");
    assert_eq!(m["shared"][0]["owner"], "quinn");
    assert_eq!(m["shared"][0]["mount"], "@quinn/plans");

    let (st, rd) = api(&app, ANN, "read", json!({"path":"@quinn/plans/a.md"})).await;
    assert_eq!(st, 200, "{rd}");
    assert_eq!(rd["content"], "plan a\n");

    let (st, rv) = api(&app, QUINN, "revoke_share", json!({"id": id})).await;
    assert_eq!(st, 200, "{rv}");
    assert_eq!(rv["revoked"], true);
    assert_eq!(rv["kind"], "local");

    let (st, _) = api(&app, ANN, "read", json!({"path":"@quinn/plans/a.md"})).await;
    assert_eq!(st, 404);
    let (st, m) = api(&app, ANN, "shared_with_me", json!({})).await;
    assert_eq!(st, 200);
    assert!(m["shared"].as_array().unwrap().is_empty(), "{m}");
}

#[tokio::test]
async fn other_user_and_admin_get_403_on_someone_elses_home() {
    let app = fixture("forbidden");
    for tok in [ANN, MORGAN] {
        let (st, r) = api(&app, tok, "share_with", json!({"path":"quinn/plans/a.md","with":"ann"})).await;
        assert_eq!(st, 403, "{r}");
        let (st, r) = api(&app, tok, "share_with", json!({"path":"quinn/plans/a.md","with":"public"})).await;
        assert_eq!(st, 403, "{r}");
    }
    // a recipient cannot re-share
    let (st, _) = api(&app, QUINN, "share_with", json!({"path":"quinn/plans","with":"ann"})).await;
    assert_eq!(st, 200);
    let (st, _) = api(&app, ANN, "share_with", json!({"path":"@quinn/plans","with":"morgan"})).await;
    assert_eq!(st, 403);
}

#[tokio::test]
async fn revoke_unknown_or_foreign_id_is_404() {
    let app = fixture("unknown");
    let (st, _) = api(&app, QUINN, "revoke_share", json!({"id":"us_doesnotexist"})).await;
    assert_eq!(st, 404);
    let (st, _) = api(&app, QUINN, "revoke_share", json!({"id":"bogus"})).await;
    assert_eq!(st, 404);
    let (_, r) = api(&app, QUINN, "share_with", json!({"path":"quinn/plans","with":"ann"})).await;
    let id = r["id"].as_str().unwrap().to_string();
    for tok in [ANN, MORGAN] {
        let (st, _) = api(&app, tok, "revoke_share", json!({"id": id})).await;
        assert_eq!(st, 404, "another user's id looks unknown");
    }
    let (st, _) = api(&app, QUINN, "revoke_share", json!({"id": id})).await;
    assert_eq!(st, 200);
}

#[tokio::test]
async fn bad_args_are_400() {
    let app = fixture("bad");
    let cases = [
        ("share_with", json!({"with":"ann"})),
        ("share_with", json!({"path":"quinn/plans"})),
        ("share_with", json!({"path":"quinn/plans","with":"ann","access":"write"})),
        ("share_with", json!({"path":"quinn/plans","with":"public","expires_in_days":0})),
        ("share_with", json!({"path":"quinn/plans","with":"ann","expires_in_days":"x"})),
        ("revoke_share", json!({})),
    ];
    for (op, body) in cases {
        let (st, r) = api(&app, QUINN, op, body.clone()).await;
        assert_eq!(st, 400, "{op} {body}: {r}");
    }
}

#[tokio::test]
async fn public_returns_a_url_and_old_link_ops_still_work() {
    let app = fixture("public");
    let (st, r) = api(&app, QUINN, "share_with", json!({"path":"quinn/plans/a.md","with":"public","expires_in_days":3})).await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["kind"], "public");
    assert!(r["url"].as_str().is_some_and(|u| !u.is_empty()), "{r}");
    let id = r["id"].as_str().unwrap().to_string();
    let (_, l) = api(&app, QUINN, "list_shares", json!({})).await;
    assert!(l["shares"].as_array().unwrap().iter().any(|s| s["id"] == id.as_str() && s["kind"] == "public"));
    let (st, rv) = api(&app, QUINN, "revoke_share", json!({"id": id})).await;
    assert_eq!(st, 200, "{rv}");
    assert_eq!(rv["kind"], "public");

    let (st, old) = api(&app, QUINN, "share_create", json!({"path":"quinn/plans/a.md"})).await;
    assert_eq!(st, 200, "{old}");
    assert!(old["url"].is_string());
    let (st, ol) = api(&app, QUINN, "share_list", json!({})).await;
    assert_eq!(st, 200, "{ol}");
    assert!(ol["shares"].is_array());
}
