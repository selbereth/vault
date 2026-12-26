//! Private homes (docs/PRIVATE-HOMES.md): the folder `<user>/` is reachable only by that user,
//! whatever root grant anyone else holds. One test per family of entry points; each proves the
//! root-grant admin `morgan` is refused in `quinn/` and `quinn` himself is allowed.
use crate::common;

use std::fs;

use axum::{
    body::Body,
    http::{header, Request, StatusCode},
    Router,
};
use common::{cookie_header, login, send, test_root};
use serde_json::{json, Value};
use vault::config::{hash_token, Access, Config, Grant, Private};
use tower::ServiceExt;

const MORGAN: &str = "morgan-root-token-private-homes-0001";
const QUINN: &str = "quinn-own-token-private-homes-0001";
const QUINN_INBOX: &str = "quinn-inbox-token-private-homes-0001";
const PW: &str = "correct-horse-battery";

fn fixture(name: &str) -> (std::path::PathBuf, Router) {
    let dir = test_root().join(format!("ph-{name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("notes")).unwrap();
    let h = vault::auth::hash_password(PW).unwrap();
    let cfg = format!(
        r#"trust_proxy = ["127.0.0.1"]

[[users]]
name = "morgan"
role = "admin"
password_hash = "{h}"
grants = [{{ folder = "", access = "readwrite", delegate = true }}]

[[users]]
name = "quinn"
password_hash = "{h}"
grants = [
  {{ folder = "inbox/to-morgan", access = "readwrite" }},
  {{ folder = "inbox/to-quinn", access = "readwrite" }},
  {{ folder = "quinn", access = "readwrite", delegate = true }},
]

[[tokens]]
label = "morgan-root"
user = "morgan"
sha256 = "{s}"
grants = [{{ folder = "", access = "readwrite" }}]

[[tokens]]
label = "quinn-own"
user = "quinn"
sha256 = "{n}"
grants = [{{ folder = "quinn", access = "readwrite" }}, {{ folder = "inbox/to-morgan", access = "readwrite" }}]

[[tokens]]
label = "quinn-inbox"
user = "quinn"
sha256 = "{ni}"
grants = [{{ folder = "inbox/to-morgan", access = "readwrite" }}, {{ folder = "inbox/to-quinn", access = "readwrite" }}]
"#,
        s = hash_token(MORGAN),
        n = hash_token(QUINN),
        ni = hash_token(QUINN_INBOX),
    );
    fs::write(dir.join("vault.toml"), cfg).unwrap();
    common::seed(&dir, "quinn/secret.md", "---\ntitle: Bob Diary\n---\nneedle-quinn links [[shared-note]]\n");
    common::seed(&dir, "quinn/mail-archive/old.md", "archived needle-quinn\n");
    common::seed(&dir, "quinn/sub/deep.md", "deep needle-quinn\n");
    common::seed(&dir, "morgan/own.md", "morgan own needle-morgan\n");
    common::seed(&dir, "shared/shared-note.md", "shared body needle-shared\n");
    common::seed(&dir, "inbox/to-morgan/m.md", "---\nfrom: quinn\ndate: 2026-01-02\ntype: fyi\nurgent: false\n---\nhello morgan\n");
    common::seed(&dir, "inbox/to-quinn/n.md", "---\nfrom: morgan\ndate: 2026-01-02\ntype: fyi\nurgent: false\n---\nhello quinn\n");
    let app = vault::http::app(&dir).unwrap();
    (dir, app)
}

async fn api(app: &Router, token: &str, op: &str, body: Value) -> (StatusCode, Value) {
    let r = send(
        app,
        "POST",
        &format!("/api/{op}"),
        &[("authorization", format!("Bearer {token}")), ("content-type", "application/json".into())],
        &body.to_string(),
    )
    .await;
    (r.status, serde_json::from_str(&r.body).unwrap_or(Value::Null))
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
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    serde_json::from_slice(&bytes).unwrap_or(Value::Null)
}

/// (is_error, payload) of one MCP tool call.
async fn tool(app: &Router, token: &str, name: &str, args: Value) -> (bool, Value) {
    let v = rpc(app, token, json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":name,"arguments":args}})).await;
    let result = &v["result"];
    let text = result["content"][0]["text"].as_str().unwrap_or("{}");
    (result["isError"].as_bool().unwrap_or(true), serde_json::from_str(text).unwrap_or(Value::Null))
}

/// True when some `"path":"…"` in the JSON text starts inside quinn's home.
fn names_quinn_home(v: &Value) -> bool {
    let t = v.to_string().to_lowercase();
    t.contains("\"path\":\"quinn/") || t.contains("\"path\":\"quinn\"") || t.contains("\"quinn/secret") || t.contains("archived needle") || t.contains("deep needle") || t.contains("quinn diary")
}

fn entry_paths(v: &Value) -> Vec<String> {
    v["entries"].as_array().map(|a| a.iter().map(|e| e["path"].as_str().unwrap().to_string()).collect()).unwrap_or_default()
}

fn config_text(dir: &std::path::Path) -> String {
    fs::read_to_string(dir.join("vault.toml")).unwrap()
}

#[tokio::test]
async fn api_ops_deny_morgan_in_nicks_home_and_allow_quinn() {
    let (dir, app) = fixture("api");
    for p in ["quinn/secret.md", "QUINN/secret.md", "QUINN/sub/deep.md", "quinn/mail-archive/old.md"] {
        let (s, v) = api(&app, MORGAN, "read", json!({"path": p})).await;
        assert!(s == StatusCode::FORBIDDEN || s == StatusCode::NOT_FOUND, "read {p}: {s} {v}");
        assert!(!v.to_string().contains("needle-quinn"), "{v}");
    }
    // list: the home is neither listable nor shown in the root listing.
    for f in ["quinn", "quinn/sub", "QUINN"] {
        let (s, _) = api(&app, MORGAN, "list", json!({"folder": f})).await;
        assert!(s.is_client_error(), "list {f}: {s}");
    }
    let (s, v) = api(&app, MORGAN, "list", json!({"folder": ""})).await;
    assert_eq!(s, StatusCode::OK);
    let root = entry_paths(&v);
    assert!(root.contains(&"morgan".to_string()) && root.contains(&"inbox".to_string()) && root.contains(&"shared".to_string()), "{root:?}");
    assert!(!root.iter().any(|p| p.eq_ignore_ascii_case("quinn")), "{root:?}");
    // search, find, backlinks.
    let (_, v) = api(&app, MORGAN, "search", json!({"query": "needle-quinn"})).await;
    assert!(!names_quinn_home(&v), "search leaked: {v}");
    assert!(!v.to_string().contains("Bob Diary"), "{v}");
    let (_, v) = api(&app, MORGAN, "find", json!({"glob": "**/*.md"})).await;
    assert!(!names_quinn_home(&v), "find leaked: {v}");
    assert!(v.to_string().contains("morgan/own.md"), "morgan keeps his own home: {v}");
    let (s, _) = api(&app, MORGAN, "find", json!({"folder": "quinn"})).await;
    assert!(s.is_client_error());
    let (s, _) = api(&app, MORGAN, "backlinks", json!({"path": "quinn/secret.md"})).await;
    assert!(s.is_client_error());
    // A note in quinn's home links to a shared note: morgan's backlinks of it must not name quinn's note.
    let (s, v) = api(&app, MORGAN, "backlinks", json!({"path": "shared/shared-note.md"})).await;
    assert_eq!(s, StatusCode::OK);
    assert!(!names_quinn_home(&v), "backlinks leaked: {v}");
    // Writes, edits, moves (both ends), deletes, shares.
    let before = fs::read_to_string(dir.join("notes/quinn/secret.md")).unwrap();
    let attempts = [
        ("write", json!({"path": "quinn/new.md", "content": "x"})),
        ("write", json!({"path": "quinn/secret.md", "content": "overwritten"})),
        ("write", json!({"path": "quinn/secret.md", "content": "more", "append": true})),
        ("edit", json!({"path": "quinn/secret.md", "old": "needle-quinn", "new": "pwned"})),
        ("move", json!({"path": "quinn/secret.md", "to": "shared/stolen.md"})),
        ("move", json!({"path": "shared/shared-note.md", "to": "quinn/planted.md"})),
        ("move", json!({"path": "morgan/own.md", "to": "QUINN/planted.md"})),
        ("delete", json!({"path": "quinn/secret.md"})),
        ("share_create", json!({"path": "quinn/secret.md"})),
        ("share_create", json!({"path": "quinn/sub"})),
    ];
    for (op, body) in attempts {
        let (s, v) = api(&app, MORGAN, op, body.clone()).await;
        assert!(s.is_client_error(), "{op} {body}: {s} {v}");
    }
    assert_eq!(fs::read_to_string(dir.join("notes/quinn/secret.md")).unwrap(), before);
    assert!(!dir.join("notes/quinn/new.md").exists() && !dir.join("notes/quinn/planted.md").exists());
    assert!(!dir.join("notes/shared/stolen.md").exists() && dir.join("notes/shared/shared-note.md").exists());

    // The home's owner (token and nothing else) is allowed everywhere in it.
    let (s, v) = api(&app, QUINN, "read", json!({"path": "quinn/secret.md"})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v.to_string().contains("needle-quinn"));
    let (s, v) = api(&app, QUINN, "list", json!({"folder": "quinn"})).await;
    assert_eq!(s, StatusCode::OK);
    assert!(entry_paths(&v).contains(&"quinn/secret.md".to_string()));
    let (s, v) = api(&app, QUINN, "search", json!({"query": "needle-quinn"})).await;
    assert_eq!(s, StatusCode::OK);
    assert!(v.to_string().contains("quinn/secret.md"), "{v}");
    let (s, _) = api(&app, QUINN, "write", json!({"path": "quinn/new.md", "content": "mine"})).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = api(&app, QUINN, "move", json!({"path": "quinn/new.md", "to": "quinn/sub/new.md"})).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = api(&app, QUINN, "delete", json!({"path": "quinn/sub/new.md"})).await;
    assert_eq!(s, StatusCode::OK);
    // Bob cannot reach morgan's home either.
    let (s, _) = api(&app, QUINN, "read", json!({"path": "morgan/own.md"})).await;
    assert!(s.is_client_error());
    // Everything else morgan could do before still works.
    for p in ["shared/shared-note.md", "morgan/own.md", "inbox/to-quinn/n.md", "inbox/to-morgan/m.md"] {
        let (s, v) = api(&app, MORGAN, "read", json!({"path": p})).await;
        assert_eq!(s, StatusCode::OK, "{p}: {v}");
    }
    let (s, _) = api(&app, MORGAN, "write", json!({"path": "shared/new.md", "content": "ok"})).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = api(&app, MORGAN, "write", json!({"path": "morgan/mail-archive/m.md", "content": "ok"})).await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn mcp_tools_follow_the_same_rule() {
    let (_d, app) = fixture("mcp");
    for (name, args) in [
        ("read", json!({"path": "quinn/secret.md"})),
        ("list", json!({"folder": "quinn"})),
        ("backlinks", json!({"path": "quinn/secret.md"})),
        ("write", json!({"path": "quinn/x.md", "content": "x"})),
        ("edit", json!({"path": "quinn/secret.md", "old": "needle", "new": "n"})),
        ("move", json!({"path": "quinn/secret.md", "to": "shared/s.md"})),
        ("delete", json!({"path": "quinn/secret.md"})),
        ("share_create", json!({"path": "quinn/secret.md"})),
    ] {
        let (err, v) = tool(&app, MORGAN, name, args).await;
        assert!(err, "{name} must be refused: {v}");
    }
    let (err, v) = tool(&app, MORGAN, "search", json!({"query": "needle-quinn"})).await;
    assert!(!err);
    assert!(!names_quinn_home(&v), "{v}");
    let (err, v) = tool(&app, MORGAN, "find", json!({"glob": "**"})).await;
    assert!(!err);
    assert!(!names_quinn_home(&v), "{v}");
    let (err, v) = tool(&app, QUINN, "read", json!({"path": "quinn/secret.md"})).await;
    assert!(!err, "{v}");
    let (err, _) = tool(&app, QUINN, "share_create", json!({"path": "quinn/secret.md"})).await;
    assert!(!err);
}

#[tokio::test]
async fn viewer_routes_and_share_links() {
    let (dir, app) = fixture("viewer");
    let morgan = login(&app, "morgan", PW, "10.0.0.1").await;
    let quinn = login(&app, "quinn", PW, "10.0.0.2").await;
    for uri in ["/view/quinn/secret.md", "/view/quinn/secret.md?raw=1", "/view/quinn/", "/view/quinn/sub/deep.md", "/view/QUINN/secret.md"] {
        let r = send(&app, "GET", uri, &[cookie_header(&morgan)], "").await;
        assert!(r.status.is_client_error(), "{uri}: {}", r.status);
        assert!(!r.body.contains("needle-quinn") && !r.body.contains("Bob Diary"), "{uri} leaked");
    }
    let root = send(&app, "GET", "/view/", &[cookie_header(&morgan)], "").await;
    assert_eq!(root.status, StatusCode::OK);
    assert!(!root.body.contains("href=\"/view/quinn"), "root page names quinn's home");
    assert!(root.body.contains("shared"));
    let search = send(&app, "GET", "/search?q=needle-quinn", &[cookie_header(&morgan)], "").await;
    assert!(!search.body.contains("quinn/secret") && !search.body.contains("Bob Diary"), "search page leaked");
    let own = send(&app, "GET", "/view/quinn/secret.md", &[cookie_header(&quinn)], "").await;
    assert_eq!(own.status, StatusCode::OK);
    assert!(own.body.contains("needle-quinn"));

    // Share links: quinn may share his own note (anonymous reads it); morgan may not.
    let (s, v) = api(&app, QUINN, "share_create", json!({"path": "quinn/secret.md"})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let url = v["url"].as_str().unwrap().to_string();
    let r = send(&app, "GET", &url, &[], "").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("needle-quinn"));
    let (s, _) = api(&app, MORGAN, "share_create", json!({"path": "quinn/secret.md"})).await;
    assert!(s.is_client_error());

    // A link morgan made by other means (a stored record for a path inside quinn's home) is dead.
    let cfg = Config::load(&dir.join("vault.toml")).unwrap();
    let rec = vault::share::ShareRecord {
        id: "shl_forged".into(),
        secret_sha256: vault::config::sha256_hex(b"shl_forged_secret"),
        target: "quinn".into(),
        kind: "folder".into(),
        created_by: "morgan".into(),
        created_via_token: String::new(),
        created_at: 1,
        expires_at: 0,
        never_expires: true,
        revoked_at: None,
    };
    let p = vault::share::principal(&rec, &cfg).expect("morgan's root grant still intersects the target");
    let store = vault::store::Store::open(&dir).unwrap();
    assert!(store.read(&p, "quinn/secret.md").is_err());
    assert!(store.list(&p, "quinn").is_err());
}

#[tokio::test]
async fn admin_cannot_grant_or_issue_access_to_a_home() {
    let (dir, app) = fixture("admin");
    let before = config_text(&dir);
    for (name, args) in [
        ("admin_set_grant", json!({"name": "morgan", "folder": "quinn/sub", "access": "read"})),
        ("admin_set_grant", json!({"name": "quinn", "folder": "morgan/x", "access": "read"})),
        ("admin_new_token", json!({"name": "quinn", "label": "grab", "grants": [{"folder": "quinn", "access": "read"}]})),
        ("admin_new_token", json!({"name": "morgan", "label": "viaother", "grants": [{"folder": "quinn/sub", "access": "read"}]})),
    ] {
        let (err, v) = tool(&app, MORGAN, name, args.clone()).await;
        assert!(err, "{name} {args} must be refused: {v}");
    }
    assert_eq!(config_text(&dir), before, "a refused call changed the config");
    // New users with a grant inside someone's home, and a name that would capture a used folder.
    let (err, _) = tool(&app, MORGAN, "admin_create_users", json!({"users": [{"name": "kim", "grants": [{"folder": "quinn/sub", "access": "read"}]}], "dry_run": false})).await;
    assert!(err);
    let (err, _) = tool(&app, MORGAN, "admin_create_users", json!({"users": [{"name": "inbox"}], "dry_run": false})).await;
    assert!(err, "a user called inbox would take the shared inbox folder as a private home");
    assert_eq!(config_text(&dir), before);

    // What stays allowed: a token for quinn without his home; morgan's own root token for himself;
    // a grant of quinn's own home to quinn.
    let (err, v) = tool(&app, MORGAN, "admin_new_token", json!({"name": "quinn", "label": "inboxonly", "grants": [{"folder": "inbox/to-morgan", "access": "readwrite"}]})).await;
    assert!(!err, "{v}");
    let (err, v) = tool(&app, MORGAN, "admin_new_token", json!({"name": "morgan", "label": "morgan-second"})).await;
    assert!(!err, "{v}");
    let (err, v) = tool(&app, MORGAN, "admin_set_grant", json!({"name": "quinn", "folder": "quinn/extra", "access": "readwrite"})).await;
    assert!(!err, "{v}");
    // The new token of morgan opens morgan's home but not quinn's.
    let tok = tool(&app, MORGAN, "admin_new_token", json!({"name": "morgan", "label": "morgan-third"})).await.1["token"].as_str().unwrap().to_string();
    let (s, _) = api(&app, &tok, "read", json!({"path": "morgan/own.md"})).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = api(&app, &tok, "read", json!({"path": "quinn/secret.md"})).await;
    assert!(s.is_client_error());
}

#[test]
fn config_load_and_save_refuse_foreign_home_grants() {
    let live_like = r#"
[[users]]
name = "morgan"
role = "admin"
grants = [{ folder = "", access = "readwrite" }]
[[users]]
name = "quinn"
grants = [{ folder = "inbox/to-morgan", access = "readwrite" }, { folder = "inbox/to-quinn", access = "readwrite" }, { folder = "quinn/mail-archive", access = "readwrite" }]
[[tokens]]
label = "quinn-inbox"
user = "quinn"
sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
grants = [{ folder = "inbox/to-morgan", access = "readwrite" }]
"#;
    let cfg = Config::parse(live_like).expect("the live shape must still load");
    let tmp = test_root().join("ph-cfgsave");
    fs::create_dir_all(&tmp).unwrap();
    cfg.save(&tmp.join("vault.toml")).unwrap();

    let bad_user = live_like.replace("grants = [{ folder = \"\", access = \"readwrite\" }]", "grants = [{ folder = \"\", access = \"readwrite\" }, { folder = \"quinn/secret\", access = \"read\" }]");
    let e = Config::parse(&bad_user).unwrap_err();
    assert!(e.message.contains("private home of user 'quinn'"), "{}", e.message);
    let bad_token = live_like.replace("grants = [{ folder = \"inbox/to-morgan\", access = \"readwrite\" }]\n", "grants = [{ folder = \"morgan/x\", access = \"read\" }]\n");
    let e = Config::parse(&bad_token).unwrap_err();
    assert!(e.message.contains("token 'quinn-inbox'") && e.message.contains("'morgan'"), "{}", e.message);
    // Case-insensitive home names.
    let e = Config::parse(&live_like.replace("quinn/mail-archive", "MORGAN/mail-archive")).unwrap_err();
    assert!(e.message.contains("private home"), "{}", e.message);
    // A mutation that slips past the checks is still caught when it is written.
    let mut c2 = cfg.clone();
    c2.users[0].grants.push(Grant { folder: "quinn/x".into(), access: Access::Read });
    assert!(c2.save(&tmp.join("vault2.toml")).is_err());
    assert!(!tmp.join("vault2.toml").exists());
}

#[test]
fn private_rule_unit_cases() {
    let cfg = Config::parse(
        r#"
[[users]]
name = "morgan"
[[users]]
name = "quinn"
"#,
    )
    .unwrap();
    let morgan = Private::for_user(&cfg, "morgan");
    assert!(morgan.blocks("quinn") && morgan.blocks("QUINN/x/y.md") && morgan.blocks("quinn/"));
    assert!(!morgan.blocks("morgan/x.md") && !morgan.blocks("MORGAN/x.md") && !morgan.blocks("shared/quinn.md") && !morgan.blocks("nickname/x.md") && !morgan.blocks(""));
    assert!(morgan.hides_dir("quinn") && morgan.hides_dir("quinn/sub") && !morgan.hides_dir("") && !morgan.hides_dir("morgan"));
    assert_eq!(morgan.redact("quinn/secret/title.md"), "quinn/(private)");
    assert_eq!(morgan.redact("shared/a.md"), "shared/a.md");
    // Peer principals: only a home's own delegation, only inside the delegated prefix.
    use vault::peer::ops::{peer_private, PeerGrant};
    let row = |folder: &str, by: Option<&str>| PeerGrant {
        id: "pg_x".into(),
        grantee: "kid@s1.example".into(),
        folder: folder.into(),
        access: Access::Read,
        created_by: by.unwrap_or("morgan").into(),
        created_at: 1,
        expires_at: None,
        revoked_at: None,
        granted_by: by.map(str::to_string),
        request_id: None,
        delegated: by.is_some(),
    };
    let p = peer_private(&cfg, &[row("", None), row("quinn/pub", Some("quinn")), row("morgan/x", Some("quinn"))]);
    assert!(!p.blocks("quinn/pub/a.md") && p.blocks("quinn/other.md") && p.blocks("quinn/pubx/a.md"));
    assert!(p.blocks("morgan/anything.md"), "a row quinn delegated on morgan's home must not open it");
    assert!(!p.blocks("shared/a.md"));
    let whole_tree = peer_private(&cfg, &[row("", None), row("", Some("morgan"))]);
    assert!(whole_tree.blocks("morgan/own.md") && whole_tree.blocks("quinn/x.md"), "a whole-tree row never opens a home");
}

#[tokio::test]
async fn audit_log_does_not_record_paths_inside_homes() {
    let (dir, app) = fixture("audit");
    let (s, _) = api(&app, QUINN, "write", json!({"path": "quinn/very-private-title.md", "content": "x"})).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = api(&app, MORGAN, "write", json!({"path": "quinn/another-private-title.md", "content": "x"})).await;
    assert!(s.is_client_error());
    let (s, _) = api(&app, MORGAN, "move", json!({"path": "morgan/own.md", "to": "quinn/leak-title.md"})).await;
    assert!(s.is_client_error());
    let (s, _) = api(&app, MORGAN, "write", json!({"path": "shared/visible-title.md", "content": "x"})).await;
    assert_eq!(s, StatusCode::OK);
    let log = fs::read_to_string(dir.join("audit.log")).unwrap();
    assert!(!log.contains("private-title") && !log.contains("leak-title"), "audit log names a path inside a home:\n{log}");
    assert!(log.contains("quinn/(private)"), "{log}");
    assert!(log.contains("shared/visible-title.md"), "other paths are still logged");
}

#[tokio::test]
async fn user_page_warns_about_reset_links_and_audits_them() {
    let (dir, app) = fixture("page");
    let morgan = login(&app, "morgan", PW, "10.0.0.3").await;
    let page = send(&app, "GET", "/admin/users/quinn", &[cookie_header(&morgan)], "").await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    assert!(page.body.contains("can sign in as this user and read their private folder"), "warning missing");
    let list = send(&app, "GET", "/admin/users", &[cookie_header(&morgan)], "").await;
    assert!(list.body.contains("not even admins can open it"), "{}", list.body);
    assert!(list.body.contains("disk or its config file"));
    // The admin's own page says the same for the password link; the reset itself is audited by
    // the existing `invite.new` event (tests/admin_users_view.rs).
    let _ = dir;
}

// ---- peer-delegated reads (a signed peer call against a real router) ---------------------------

mod peer {
    use super::*;
    use std::{net::SocketAddr, time::Duration};
    use vault::{
        peer::{client::PeerClient, identity::Identity, ops::PeerGrants, registry::Registry},
        util,
    };

    const PEER: &str = "bob.example";
    const BRO: &str = "bob@bob.example";

    fn identity() -> Identity {
        Identity::from_seed([42; 32])
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn peers_reach_a_home_only_through_its_owners_own_delegation() {
        let dir = test_root().join("ph-peer");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("notes")).unwrap();
        fs::write(
            dir.join("vault.toml"),
            r#"[peer]
allow_http_loopback = true

[[users]]
name = "morgan"
role = "admin"
grants = [{ folder = "", access = "readwrite", delegate = true }]

[[users]]
name = "quinn"
grants = [{ folder = "quinn", access = "readwrite", delegate = true }]
"#,
        )
        .unwrap();
        for (p, t) in [
            ("quinn/pub/a.md", "quinn public needle\n"),
            ("quinn/other.md", "quinn other needle\n"),
            ("morgan/own.md", "morgan own needle\n"),
            ("shared/s.md", "shared needle\n"),
        ] {
            common::seed(&dir, p, t);
        }
        let now = util::now_secs();
        let mut reg = Registry::default();
        reg.add_pending(PEER, &identity().public_b64(), None, &[], now - 100).unwrap();
        reg.approve(PEER, "test", now - 90).unwrap();
        reg.save(&dir).unwrap();
        // An admin row on the whole tree, a row morgan delegated on quinn's pub folder (not his to
        // give), and a row quinn delegated himself on quinn/pub.
        let mut t = PeerGrants::load(&dir).unwrap();
        t.add(BRO, "", vault::config::Access::Read, "morgan", now - 50, None).unwrap();
        t.add_delegated(BRO, "quinn/pub", vault::config::Access::Read, "morgan", None, now - 50, None).unwrap();
        t.save(&dir).unwrap();
        let app = vault::http::app(&dir).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap() });
        let client = PeerClient::new(identity(), PEER, true).with_timeouts(Duration::from_secs(5), Duration::from_secs(8));
        let call = |op: &'static str, body: Value| {
            let (client, url) = (&client, url.clone());
            async move { client.call_url(&url, op, BRO, &body).await }
        };
        // Whole-tree row and morgan's delegation: shared is readable, no home is.
        assert!(call("read", json!({"path": "shared/s.md"})).await.is_ok());
        for p in ["quinn/pub/a.md", "quinn/other.md", "morgan/own.md"] {
            assert!(call("read", json!({"path": p})).await.is_err(), "{p} must stay closed");
        }
        let v = call("search", json!({"query": "needle"})).await.unwrap().to_string();
        assert!(v.contains("shared/s.md") && !v.contains("quinn/") && !v.contains("morgan/own"), "{v}");
        let v = call("list", json!({"folder": ""})).await.unwrap().to_string();
        assert!(!v.contains("\"quinn") && !v.contains("\"morgan"), "{v}");
        {
            let v = call("list", json!({"folder": "quinn"})).await.map(|v| v.to_string()).unwrap_or_default();
            assert!(!v.contains("pub") && !v.contains("other"), "{v}");
        }
        assert!(call("write", json!({"path": "quinn/pub/w.md", "content": "x", "absent": true})).await.is_err());

        // Bob delegates his pub folder himself: that prefix opens, nothing else in his home.
        let mut t = PeerGrants::load(&dir).unwrap();
        t.add_delegated(BRO, "quinn/pub", vault::config::Access::Read, "quinn", None, now - 40, None).unwrap();
        t.save(&dir).unwrap();
        let v = call("read", json!({"path": "quinn/pub/a.md"})).await.unwrap().to_string();
        assert!(v.contains("quinn public needle"), "{v}");
        for p in ["quinn/other.md", "morgan/own.md"] {
            assert!(call("read", json!({"path": p})).await.is_err(), "{p} must stay closed");
        }
        let v = call("search", json!({"query": "needle"})).await.unwrap().to_string();
        assert!(v.contains("quinn/pub/a.md") && !v.contains("quinn/other") && !v.contains("morgan/own"), "{v}");
    }
}
