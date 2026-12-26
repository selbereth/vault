//! S22: share creation and revocation are audited without titles, URLs, secrets or raw home paths.
use crate::common;

use std::fs;

use common::{seed, test_root};
use vault::config::{hash_token, Access, Config, Token};
use vault::store::Store;
use vault::user_share_ops as ops;

const NICK: &str = "nick-full-token-sharing-ops-0001";
const NOW: u64 = 1_000_000_000;

fn fixture(name: &str, ann_status: &str) -> (std::path::PathBuf, Store, Config) {
    let dir = test_root().join(format!("saud-{name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("notes")).unwrap();
    let cfg = format!(
        r#"
[[users]]
name = "sam"
role = "admin"
grants = [{{ folder = "", access = "readwrite" }}]

[[users]]
name = "nick"
grants = [{{ folder = "nick", access = "readwrite" }}]

[[users]]
name = "ann"
status = "{ann_status}"
grants = [{{ folder = "ann", access = "readwrite" }}]

[[tokens]]
label = "nick-full"
user = "nick"
sha256 = "{n}"
grants = [{{ folder = "nick", access = "readwrite" }}]
"#,
        n = hash_token(NICK),
    );
    fs::write(dir.join("vault.toml"), cfg).unwrap();
    seed(&dir, "nick/plans/a.md", "plan a\n");
    seed(&dir, "ann/own.md", "ann\n");
    let store = Store::open(&dir).unwrap();
    let c = Config::load(&dir.join("vault.toml")).unwrap();
    (dir, store, c)
}

fn session(cfg: &Config, user: &str) -> Token {
    cfg.session_principal(user).expect("session")
}

fn share(cfg: &Config, store: &Store, dir: &std::path::Path, who: &Token, path: &str, with: &str) -> vault::Result<serde_json::Value> {
    ops::share_with(cfg, store, dir, who, path, with, Access::Read, None, NOW)
}


fn audit_text(dir: &std::path::Path) -> String {
    vault::audit::flush(dir);
    fs::read_to_string(dir.join("audit.log")).unwrap_or_default()
}

fn lines(dir: &std::path::Path, action: &str) -> Vec<serde_json::Value> {
    audit_text(dir)
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|v| v["action"] == action)
        .collect()
}

fn assert_clean(text: &str) {
    for bad in ["plans/a.md", "plans", "a.md", "shl_", "?share=", "http", "own.md"] {
        // `shl_` is allowed only as the id prefix of a revoke line; checked separately below.
        if bad == "shl_" {
            continue;
        }
        assert!(!text.contains(bad), "audit text leaks {bad}: {text}");
    }
}

#[test]
fn local_create_and_revoke_are_audited_redacted() {
    let (dir, store, cfg) = fixture("local", "active");
    let nick = session(&cfg, "nick");
    let r = share(&cfg, &store, &dir, &nick, "nick/plans/a.md", "ann").unwrap();
    let id = r["id"].as_str().unwrap().to_string();
    ops::revoke_share(&cfg, &store, &dir, &nick, &id, NOW).unwrap();
    let c = lines(&dir, "share.create");
    assert_eq!(c.len(), 1);
    assert_eq!(c[0]["id"], id.as_str());
    assert_eq!(c[0]["kind"], "local");
    assert_eq!(c[0]["actor"], "nick");
    assert_eq!(c[0]["via"], "session:nick");
    assert_eq!(c[0]["grantee"], "ann");
    assert_eq!(c[0]["path"], "nick/(private)");
    assert_eq!(c[0]["result"], "ok");
    let v = lines(&dir, "share.revoke");
    assert_eq!(v.len(), 1);
    assert_eq!(v[0]["id"], id.as_str());
    assert_eq!(v[0]["kind"], "local");
    assert_eq!(v[0]["path"], "nick/(private)");
    assert_eq!(v[0]["grantee"], "ann");
    assert_eq!(v[0]["result"], "ok");
    assert_clean(&audit_text(&dir));
    let sec = fs::read_to_string(dir.join("security.log")).unwrap_or_default();
    assert!(sec.contains("share.create") && sec.contains("share.revoke"));
}

#[test]
fn public_share_log_has_no_secret_url_or_grantee() {
    let (dir, store, cfg) = fixture("public", "active");
    let nick = session(&cfg, "nick");
    let r = share(&cfg, &store, &dir, &nick, "nick/plans/a.md", "public").unwrap();
    let id = r["id"].as_str().unwrap().to_string();
    let url = r["url"].as_str().unwrap().to_string();
    let secret = url.split("share=").nth(1).unwrap_or("").to_string();
    assert!(secret.starts_with("shl_"), "{url}");
    let c = lines(&dir, "share.create");
    assert_eq!(c[0]["kind"], "public");
    assert_eq!(c[0]["id"], id.as_str());
    assert!(c[0]["grantee"].is_null());
    assert_eq!(c[0]["path"], "nick/(private)");
    ops::revoke_share(&cfg, &store, &dir, &nick, &id, NOW).unwrap();
    let v = lines(&dir, "share.revoke");
    assert_eq!(v[0]["kind"], "public");
    assert!(v[0]["grantee"].is_null());
    let text = audit_text(&dir);
    assert_eq!(text.matches("shl_").count(), 2, "only the two ids: {text}");
    assert!(!text.contains(&secret), "{text}");
    assert!(!text.contains("?share="), "{text}");
    assert_clean(&text);
    let sec = fs::read_to_string(dir.join("security.log")).unwrap_or_default();
    assert!(!sec.contains(&secret) && !sec.contains("?share="));
}

#[test]
fn denied_attempts_are_logged_denied_and_redacted() {
    let (dir, store, cfg) = fixture("denied", "active");
    let (nick, ann, sam) = (session(&cfg, "nick"), session(&cfg, "ann"), session(&cfg, "sam"));
    // non-owner, admin on someone else's home, re-share of a mount path
    assert!(share(&cfg, &store, &dir, &ann, "nick/plans/a.md", "public").is_err());
    assert!(share(&cfg, &store, &dir, &sam, "nick/plans/a.md", "ann").is_err());
    assert!(share(&cfg, &store, &dir, &ann, "@nick/plans/a.md", "sam").is_err());
    // revoke of someone else's share
    let id = share(&cfg, &store, &dir, &nick, "nick/plans/a.md", "ann").unwrap()["id"].as_str().unwrap().to_string();
    assert!(ops::revoke_share(&cfg, &store, &dir, &ann, &id, NOW).is_err());
    let c = lines(&dir, "share.create");
    let denied: Vec<_> = c.iter().filter(|v| v["result"] == "denied").collect();
    assert_eq!(denied.len(), 3, "{c:?}");
    assert_eq!(denied[0]["actor"], "ann");
    assert_eq!(denied[0]["kind"], "public");
    assert_eq!(denied[0]["path"], "nick/(private)");
    assert_eq!(denied[1]["actor"], "sam");
    assert_eq!(denied[2]["path"], "@nick/(private)");
    let v = lines(&dir, "share.revoke");
    assert_eq!(v.len(), 1);
    assert_eq!(v[0]["actor"], "ann");
    assert_ne!(v[0]["result"], "ok");
    assert_clean(&audit_text(&dir));
    let sec = fs::read_to_string(dir.join("security.log")).unwrap();
    assert!(sec.contains("denied"));
}

mod mcp {
    use super::*;
    use axum::{
        body::Body,
        http::{header, Request},
    };
    use serde_json::json;
    use tower::ServiceExt;

    const TOK: &str = "nick-audit-mcp-token-0001";

    #[tokio::test]
    async fn mcp_share_with_leaves_no_raw_path_title_or_secret() {
        let dir = test_root().join("saud-mcp");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("notes")).unwrap();
        fs::write(
            dir.join("vault.toml"),
            format!(
                r#"
[[users]]
name = "nick"
grants = [{{ folder = "nick", access = "readwrite" }}]

[[users]]
name = "ann"
grants = [{{ folder = "ann", access = "readwrite" }}]

[[tokens]]
label = "nick"
user = "nick"
sha256 = "{}"
grants = [{{ folder = "nick", access = "readwrite" }}]
"#,
                hash_token(TOK)
            ),
        )
        .unwrap();
        seed(&dir, "nick/plans/a.md", "plan a\n");
        let app = vault::http::app(&dir).unwrap();
        for with in ["ann", "public"] {
            let req = Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ACCEPT, "application/json, text/event-stream")
                .header(header::AUTHORIZATION, format!("Bearer {TOK}"))
                .body(Body::from(
                    json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"share_with","arguments":{"path":"nick/plans/a.md","with":with}}}).to_string(),
                ))
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            let b = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
            assert!(!String::from_utf8_lossy(&b).contains("\"isError\":true"), "{}", String::from_utf8_lossy(&b));
        }
        let text = audit_text(&dir);
        assert!(text.contains("share.create"), "{text}");
        assert_clean(&text);
        assert!(!text.contains("?share="), "{text}");
    }
}
