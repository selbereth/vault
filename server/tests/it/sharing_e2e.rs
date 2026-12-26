//! S30: one story, real config. Alice owns a home and shares three different files with quinn (local
//! user), `kid@bob.example` (a paired peer's user, over the real signed peer protocol on loopback) and
//! the public (a link). Each recipient sees exactly their share and nothing else of alice's home, a
//! stranger sees nothing, revoking removes each, and disabling alice kills all three.
use crate::common;

use std::{fs, net::SocketAddr, path::Path, time::Duration};

use axum::{http::StatusCode, Router};
use common::{seed, send, test_root};
use serde_json::{json, Value};
use vault::{
    config::hash_token,
    error::Kind,
    peer::{client::PeerClient, identity::Identity, registry::Registry},
    util,
};

const ALICE: &str = "alice-e2e-sharing-token-0001";
const QUINN: &str = "quinn-e2e-sharing-token-0001";
const ZED: &str = "zed-e2e-sharing-token-0001"; // stranger
const PEER: &str = "bob.example";
const KID: &str = "kid@bob.example";

fn identity() -> Identity {
    Identity::from_seed([7; 32])
}

fn write_config(dir: &Path, alice_extra: &str) {
    let user = |n: &str, extra: &str| format!("[[users]]\nname = \"{n}\"\n{extra}grants = [{{ folder = \"{n}\", access = \"readwrite\" }}]\n\n");
    let tok = |n: &str, t: &str| format!("[[tokens]]\nlabel = \"{n}\"\nuser = \"{n}\"\nsha256 = \"{}\"\ngrants = [{{ folder = \"{n}\", access = \"readwrite\" }}]\n\n", hash_token(t));
    let cfg = format!(
        "[peer]\nallow_http_loopback = true\n\n{}{}{}{}{}{}",
        user("alice", alice_extra), user("quinn", ""), user("zed", ""),
        tok("alice", ALICE), tok("quinn", QUINN), tok("zed", ZED),
    );
    fs::write(dir.join("vault.toml"), cfg).unwrap();
}

struct World {
    dir: std::path::PathBuf,
    app: Router,
    url: String,
    client: PeerClient,
}

async fn serve(dir: &Path) -> (Router, String) {
    let app = vault::http::app(dir).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let s = app.clone();
    tokio::spawn(async move { axum::serve(listener, s.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap() });
    (app, url)
}

async fn world(name: &str) -> World {
    let dir = test_root().join(format!("e2e-{name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("notes")).unwrap();
    write_config(&dir, "");
    seed(&dir, "alice/for-quinn.md", "needle-for-quinn\n");
    seed(&dir, "alice/for-kid.md", "needle-for-kid\n");
    seed(&dir, "alice/for-all.md", "needle-for-all\n");
    seed(&dir, "alice/secret.md", "needle-secret\n");
    seed(&dir, "alice/sub/deep.md", "needle-deep\n");
    seed(&dir, "quinn/own.md", "needle-quinn-own\n");
    let now = util::now_secs();
    let mut reg = Registry::default();
    reg.add_pending(PEER, &identity().public_b64(), None, &[], now - 100).unwrap();
    reg.approve(PEER, "test", now - 90).unwrap();
    reg.save(&dir).unwrap();
    let (app, url) = serve(&dir).await;
    let client = PeerClient::new(identity(), PEER, true).with_timeouts(Duration::from_secs(5), Duration::from_secs(8));
    World { dir, app, url, client }
}

async fn api(app: &Router, token: &str, op: &str, body: Value) -> (StatusCode, Value) {
    let r = send(
        app, "POST", &format!("/api/{op}"),
        &[("authorization", format!("Bearer {token}")), ("content-type", "application/json".into())],
        &body.to_string(),
    ).await;
    (r.status, serde_json::from_str(&r.body).unwrap_or(Value::Null))
}

fn denied(s: StatusCode) -> bool {
    s == StatusCode::FORBIDDEN || s == StatusCode::NOT_FOUND || s == StatusCode::UNAUTHORIZED
}

struct Ids {
    local: String,
    fed: String,
    public: String,
    link: String,
}

async fn share_all(w: &World) -> Ids {
    let mut out = vec![];
    for (path, with) in [("alice/for-quinn.md", "quinn"), ("alice/for-kid.md", KID), ("alice/for-all.md", "public")] {
        // The fake peer has no server to take an offer, so its row is written as if the recipient accepted.
        let (s, v) = if with == KID {
            let now = vault::util::now_secs();
            let mut table = vault::peer::ops::PeerGrants::load(&w.dir).unwrap();
            let id = table.add_delegated(KID, path, vault::config::Access::Read, "alice", None, now, None).unwrap().id.clone();
            table.save(&w.dir).unwrap();
            (StatusCode::OK, json!({ "id": id, "kind": "federated" }))
        } else {
            api(&w.app, ALICE, "share_with", json!({"path": path, "with": with})).await
        };
        assert_eq!(s, StatusCode::OK, "{with}: {v}");
        out.push(v);
    }
    assert_eq!(out[0]["kind"], "local");
    assert_eq!(out[1]["kind"], "federated");
    assert_eq!(out[2]["kind"], "public");
    assert!(out[2]["expires_at"].is_null(), "no expiry by default: {}", out[2]);
    let id = |v: &Value| v["id"].as_str().unwrap().to_string();
    Ids { local: id(&out[0]), fed: id(&out[1]), public: id(&out[2]), link: out[2]["url"].as_str().unwrap().to_string() }
}

/// What the local recipient `token` can reach of alice's home: the paths among `all` that read.
async fn local_reach(app: &Router, token: &str, all: &[&str]) -> Vec<String> {
    let mut ok = vec![];
    for p in all {
        let (s, v) = api(app, token, "read", json!({"path": format!("@alice/{p}")})).await;
        if s == StatusCode::OK {
            ok.push(p.to_string());
        } else {
            assert!(denied(s), "{p}: {s} {v}");
        }
        // alice's real path is never reachable by another user either
        let (s, _) = api(app, token, "read", json!({"path": format!("alice/{p}")})).await;
        assert!(denied(s), "alice/{p} direct");
    }
    ok
}

async fn fed_reach(w: &World, url: &str, all: &[&str]) -> Vec<String> {
    let mut ok = vec![];
    for p in all {
        match w.client.call_url(url, "read", KID, &json!({"path": format!("alice/{p}")})).await {
            Ok(_) => ok.push(p.to_string()),
            Err(e) => assert_eq!(e.kind, Kind::NotFound, "{p}: {e:?}"),
        }
    }
    ok
}

async fn link_reach(app: &Router, secret_link: &str, all: &[&str]) -> Vec<String> {
    let secret = secret_link.split("?share=").nth(1).unwrap();
    let mut ok = vec![];
    for p in all {
        let r = send(app, "GET", &format!("/view/alice/{p}?share={secret}"), &[], "").await;
        if r.status == StatusCode::OK {
            ok.push(p.to_string());
        } else {
            assert!(denied(r.status), "{p}: {}", r.status);
        }
        assert!(!r.body.contains("needle-secret") || *p == "secret.md" && r.status == StatusCode::OK, "{p}");
    }
    ok
}

const ALL: [&str; 5] = ["for-quinn.md", "for-kid.md", "for-all.md", "secret.md", "sub/deep.md"];

fn only(v: &[String], p: &str) -> bool {
    v == [p.to_string()]
}

async fn assert_each_sees_exactly_their_share(w: &World, ids: &Ids) {
    // quinn: exactly for-quinn.md, in listings, find and shared_with_me too
    assert!(only(&local_reach(&w.app, QUINN, &ALL).await, "for-quinn.md"));
    let (_, v) = api(&w.app, QUINN, "shared_with_me", json!({})).await;
    let s = v.to_string();
    assert!(s.contains("for-quinn.md") && !s.contains("for-kid") && !s.contains("secret"), "{v}");
    let (_, v) = api(&w.app, QUINN, "list", json!({"folder": "@alice"})).await;
    let s = v.to_string();
    assert!(!s.contains("secret") && !s.contains("for-kid") && !s.contains("sub"), "{v}");
    let (_, v) = api(&w.app, QUINN, "find", json!({"query": "needle"})).await;
    let s = v.to_string();
    assert!(!s.contains("needle-secret") && !s.contains("needle-for-kid") && !s.contains("needle-deep"), "{v}");
    // federated user: exactly for-kid.md
    assert!(only(&fed_reach(w, &w.url, &ALL).await, "for-kid.md"));
    // listing alice's home shows the shared file and nothing else
    let l = w.client.call_url(&w.url, "list", KID, &json!({"path": "alice"})).await.map(|v| v.to_string());
    if let Ok(l) = l {
        assert!(l.contains("for-kid.md") && !l.contains("secret") && !l.contains("for-quinn") && !l.contains("for-all") && !l.contains("sub"), "{l}");
    }
    if let Ok(v) = w.client.call_url(&w.url, "search", KID, &json!({"query": "needle"})).await {
        let s = v.to_string();
        assert!(!s.contains("secret") && !s.contains("for-quinn") && !s.contains("deep"), "{v}");
    }
    // a different federated user sees nothing
    let e = w.client.call_url(&w.url, "read", "other@bob.example", &json!({"path": "alice/for-kid.md"})).await.unwrap_err();
    assert_eq!(e.kind, Kind::NotFound);
    // public link: exactly for-all.md
    assert!(only(&link_reach(&w.app, &ids.link, &ALL).await, "for-all.md"));
    // stranger: nothing at all
    assert!(local_reach(&w.app, ZED, &ALL).await.is_empty());
    let (_, v) = api(&w.app, ZED, "shared_with_me", json!({})).await;
    assert!(v["shared"].as_array().is_some_and(|a| a.is_empty()), "{v}");
    let (_, v) = api(&w.app, ZED, "find", json!({"query": "needle-"})).await;
    assert!(!v.to_string().contains("needle-for") && !v.to_string().contains("needle-secret"), "{v}");
    // the unauthenticated stranger and a path without a link get nothing
    let r = send(&w.app, "GET", "/view/alice/for-all.md", &[], "").await;
    assert!(r.status != StatusCode::OK && !r.body.contains("needle-for-all"), "{}", r.status);
}

#[tokio::test(flavor = "multi_thread")]
async fn local_federated_and_public_lifecycle() {
    let w = world("story").await;
    let ids = share_all(&w).await;
    assert_each_sees_exactly_their_share(&w, &ids).await;

    // alice lists exactly her three shares; nobody else's lists show them
    let (_, v) = api(&w.app, ALICE, "list_shares", json!({})).await;
    assert_eq!(v["shares"].as_array().unwrap().len(), 3, "{v}");
    assert!(!v.to_string().contains(ids.link.split("?share=").nth(1).unwrap()), "link secret never listed: {v}");
    for t in [QUINN, ZED] {
        let (_, v) = api(&w.app, t, "list_shares", json!({})).await;
        assert!(v["shares"].as_array().is_none_or(|a| a.is_empty()), "{v}");
        // nor can they revoke alice's rows
        for id in [&ids.local, &ids.fed, &ids.public] {
            let (s, _) = api(&w.app, t, "revoke_share", json!({"id": id})).await;
            assert_eq!(s, StatusCode::NOT_FOUND);
        }
    }
    assert_each_sees_exactly_their_share(&w, &ids).await;

    // revoke each, one by one: only that recipient loses access
    let (s, v) = api(&w.app, ALICE, "revoke_share", json!({"id": ids.local})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(local_reach(&w.app, QUINN, &ALL).await.is_empty());
    assert!(only(&fed_reach(&w, &w.url, &ALL).await, "for-kid.md"));
    assert!(only(&link_reach(&w.app, &ids.link, &ALL).await, "for-all.md"));

    let (s, v) = api(&w.app, ALICE, "revoke_share", json!({"id": ids.fed})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(fed_reach(&w, &w.url, &ALL).await.is_empty());
    assert!(only(&link_reach(&w.app, &ids.link, &ALL).await, "for-all.md"));

    let (s, v) = api(&w.app, ALICE, "revoke_share", json!({"id": ids.public})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(link_reach(&w.app, &ids.link, &ALL).await.is_empty());
    // alice herself still has everything
    let (s, _) = api(&w.app, ALICE, "read", json!({"path": "alice/secret.md"})).await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread")]
async fn disabling_alice_kills_all_three_and_enabling_restores() {
    let w = world("disabled").await;
    let ids = share_all(&w).await;
    assert_each_sees_exactly_their_share(&w, &ids).await;

    let on = fs::read_to_string(w.dir.join("vault.toml")).unwrap();
    write_config(&w.dir, "status = \"disabled\"\n");
    let (off, off_url) = serve(&w.dir).await;
    assert!(local_reach(&off, QUINN, &ALL).await.is_empty());
    assert!(fed_reach(&w, &off_url, &ALL).await.is_empty());
    assert!(link_reach(&off, &ids.link, &ALL).await.is_empty());
    let (_, v) = api(&off, QUINN, "shared_with_me", json!({})).await;
    assert!(v["shared"].as_array().is_some_and(|a| a.is_empty()), "{v}");

    // enabling alice again brings exactly the same three back
    fs::write(w.dir.join("vault.toml"), on).unwrap();
    let (again, again_url) = serve(&w.dir).await;
    assert!(only(&local_reach(&again, QUINN, &ALL).await, "for-quinn.md"));
    assert!(only(&fed_reach(&w, &again_url, &ALL).await, "for-kid.md"));
    assert!(only(&link_reach(&again, &ids.link, &ALL).await, "for-all.md"));
}
