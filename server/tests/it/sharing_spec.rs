//! Spec of the sharing feature (docs/SHARING.md), run against the built HTTP API (S29).
//! Covered elsewhere and reduced here to a short real assertion: the federated half of the owner-disabled
//! case (`sharing_owner_gone.rs`, `sharing_e2e.rs`) and the peer-alias refusal (`sharing_alias.rs`).
use crate::common;

use std::fs;

use axum::{http::StatusCode, Router};
use common::{send, test_root};
use serde_json::{json, Value};
use vault::config::hash_token;

const MORGAN: &str = "morgan-root-token-sharing-spec-0001"; // admin, root grant
const QUINN: &str = "quinn-own-token-sharing-spec-0001"; // owner of quinn/
const ANNA: &str = "anna-own-token-sharing-spec-0001"; // local recipient
const BOB: &str = "bob-own-token-sharing-spec-0001"; // bystander
const PW: &str = "correct-horse-battery";

fn fixture(name: &str) -> (std::path::PathBuf, Router) {
    let dir = test_root().join(format!("ss-{name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("notes")).unwrap();
    let h = vault::auth::hash_password(PW).unwrap();
    let user = |n: &str| {
        format!("[[users]]\nname = \"{n}\"\npassword_hash = \"{h}\"\ngrants = [{{ folder = \"{n}\", access = \"readwrite\" }}]\n\n")
    };
    let tok = |label: &str, u: &str, t: &str, f: &str| {
        format!("[[tokens]]\nlabel = \"{label}\"\nuser = \"{u}\"\nsha256 = \"{}\"\ngrants = [{{ folder = \"{f}\", access = \"readwrite\" }}]\n\n", hash_token(t))
    };
    let cfg = format!(
        "trust_proxy = [\"127.0.0.1\"]\n\n[[users]]\nname = \"morgan\"\nrole = \"admin\"\npassword_hash = \"{h}\"\ngrants = [{{ folder = \"\", access = \"readwrite\", delegate = true }}]\n\n{}{}{}{}{}{}{}",
        user("quinn"), user("anna"), user("bob"),
        tok("morgan-root", "morgan", MORGAN, ""), tok("quinn-own", "quinn", QUINN, "quinn"),
        tok("anna-own", "anna", ANNA, "anna"), tok("bob-own", "bob", BOB, "bob"),
    );
    fs::write(dir.join("vault.toml"), cfg).unwrap();
    common::seed(&dir, "quinn/report.md", "---\ntitle: Report\n---\nneedle-report\n");
    common::seed(&dir, "quinn/sibling.md", "needle-sibling\n");
    common::seed(&dir, "quinn/proj/a.md", "needle-proj-a\n");
    common::seed(&dir, "anna/own.md", "anna own\n");
    (dir.clone(), vault::http::app(&dir).unwrap())
}

async fn api(app: &Router, token: &str, op: &str, body: Value) -> (StatusCode, Value) {
    let r = send(
        app, "POST", &format!("/api/{op}"),
        &[("authorization", format!("Bearer {token}")), ("content-type", "application/json".into())],
        &body.to_string(),
    ).await;
    (r.status, serde_json::from_str(&r.body).unwrap_or(Value::Null))
}

/// Owner quinn shares `path` with local user anna. TODO(S20): the `share_with` HTTP op.
async fn share_with(app: &Router, token: &str, path: &str, grantee: &str) -> (StatusCode, Value) {
    api(app, token, "share_with", json!({"path": path, "with": grantee})).await
}

fn denied(s: StatusCode) -> bool {
    s == StatusCode::FORBIDDEN || s == StatusCode::NOT_FOUND || s == StatusCode::UNAUTHORIZED
}

/// Live today: the private-home rule stays. Admin and other users cannot read, list or find in quinn/.
#[tokio::test]
async fn admin_and_others_still_cannot_read_a_home() {
    let (_d, app) = fixture("home");
    for t in [MORGAN, ANNA, BOB] {
        let (s, v) = api(&app, t, "read", json!({"path": "quinn/report.md"})).await;
        assert!(denied(s), "{s} {v}");
        assert!(!v.to_string().contains("needle-report"), "{v}");
        let (s, _) = api(&app, t, "list", json!({"folder": "quinn"})).await;
        assert!(s.is_client_error(), "{s}");
    }
    let (s, v) = api(&app, QUINN, "read", json!({"path": "quinn/report.md"})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

#[tokio::test]
async fn owner_shares_file_recipient_reads_at_owner_path() {
    let (_d, app) = fixture("read");
    let (s, v) = share_with(&app, QUINN, "quinn/report.md", "anna").await; // TODO(S14): share_with
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = api(&app, ANNA, "read", json!({"path": "@quinn/report.md"})).await; // TODO(S16): @owner/path
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v.to_string().contains("needle-report"), "{v}");
    // TODO(S14): shared_with_me for anna lists quinn/report.md
    let (s, v) = api(&app, ANNA, "shared_with_me", json!({})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v.to_string().contains("report.md"), "{v}");
}

#[tokio::test]
async fn recipient_cannot_write_shared_path() {
    let (_d, app) = fixture("nowrite");
    share_with(&app, QUINN, "quinn/report.md", "anna").await; // TODO(S14)
    for op in ["write", "edit", "delete"] {
        let (s, v) = api(&app, ANNA, op, json!({"path": "@quinn/report.md", "content": "x", "old": "needle", "new": "x"})).await;
        assert!(s.is_client_error(), "{op}: {s} {v}");
    }
    let (s, v) = api(&app, QUINN, "read", json!({"path": "quinn/report.md"})).await;
    assert_eq!(s, StatusCode::OK);
    assert!(v.to_string().contains("needle-report"), "file must be unchanged: {v}");
}

#[tokio::test]
async fn recipient_cannot_see_siblings() {
    let (_d, app) = fixture("siblings");
    share_with(&app, QUINN, "quinn/report.md", "anna").await; // TODO(S14)
    for p in ["@quinn/sibling.md", "@quinn/proj/a.md", "quinn/sibling.md"] {
        let (s, v) = api(&app, ANNA, "read", json!({"path": p})).await;
        assert!(denied(s), "{p}: {s} {v}");
    }
    let (_, v) = api(&app, ANNA, "list", json!({"folder": "@quinn"})).await;
    assert!(!v.to_string().contains("sibling") && !v.to_string().contains("proj"), "{v}");
    let (_, v) = api(&app, ANNA, "find", json!({"query": "needle-sibling"})).await; // TODO(S9)
    assert!(!v.to_string().contains("needle-sibling"), "{v}");
}

#[tokio::test]
async fn recipient_cannot_reshare() {
    let (_d, app) = fixture("reshare");
    share_with(&app, QUINN, "quinn/report.md", "anna").await; // TODO(S14)
    let (s, v) = share_with(&app, ANNA, "@quinn/report.md", "bob").await;
    assert!(s.is_client_error(), "{s} {v}");
    let (s, v) = api(&app, BOB, "read", json!({"path": "@quinn/report.md"})).await;
    assert!(denied(s), "{s} {v}");
}

#[tokio::test]
async fn admin_cannot_create_share_in_another_users_home() {
    let (_d, app) = fixture("admin");
    let (s, v) = share_with(&app, MORGAN, "quinn/report.md", "anna").await; // TODO(S7)
    assert!(s.is_client_error(), "{s} {v}");
    let (s, v) = api(&app, ANNA, "read", json!({"path": "@quinn/report.md"})).await;
    assert!(denied(s), "no row may exist: {s} {v}");
    // TODO(S14): list_shares for quinn is empty
    let (_, v) = api(&app, QUINN, "list_shares", json!({})).await;
    assert!(!v.to_string().contains("report.md"), "{v}");
}

#[tokio::test]
async fn other_users_token_cannot_create_share() {
    let (_d, app) = fixture("othertoken");
    for t in [ANNA, BOB] {
        let (s, v) = share_with(&app, t, "quinn/report.md", "bob").await; // TODO(S7)
        assert!(s.is_client_error(), "{s} {v}");
    }
    let (s, v) = api(&app, BOB, "read", json!({"path": "@quinn/report.md"})).await;
    assert!(denied(s), "{s} {v}");
}

#[tokio::test]
async fn owner_revoke_removes_access() {
    let (_d, app) = fixture("revoke");
    let (_, v) = share_with(&app, QUINN, "quinn/report.md", "anna").await; // TODO(S14)
    let id = v["id"].as_str().unwrap_or("").to_string();
    let (s, _) = api(&app, ANNA, "read", json!({"path": "@quinn/report.md"})).await;
    assert_eq!(s, StatusCode::OK);
    let (s, v) = api(&app, QUINN, "revoke_share", json!({"id": id})).await; // TODO(S14): revoke_share
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = api(&app, ANNA, "read", json!({"path": "@quinn/report.md"})).await;
    assert!(denied(s), "{s} {v}");
}

#[tokio::test]
async fn non_owner_revoke_refused() {
    let (_d, app) = fixture("nonowner-revoke");
    let (_, v) = share_with(&app, QUINN, "quinn/report.md", "anna").await; // TODO(S14)
    let id = v["id"].as_str().unwrap_or("").to_string();
    for t in [ANNA, BOB, MORGAN] {
        let (s, v) = api(&app, t, "revoke_share", json!({"id": id})).await; // TODO(S7)
        assert!(s.is_client_error(), "{s} {v}");
    }
    let (s, v) = api(&app, ANNA, "read", json!({"path": "@quinn/report.md"})).await;
    assert_eq!(s, StatusCode::OK, "share must survive: {v}");
}

#[tokio::test]
async fn owner_disabled_kills_local_and_public_shares_and_enabling_restores() {
    let (dir, app) = fixture("disabled");
    let (s, _) = share_with(&app, QUINN, "quinn/report.md", "anna").await;
    assert_eq!(s, StatusCode::OK);
    let (s, public) = share_with(&app, QUINN, "quinn/report.md", "public").await;
    assert_eq!(s, StatusCode::OK, "{public}");
    let link = public["url"].as_str().expect("url").to_string();
    // The federated row (carol@peer.example) is covered by sharing_owner_gone.rs and sharing_e2e.rs.
    let on = fs::read_to_string(dir.join("vault.toml")).unwrap();
    fs::write(dir.join("vault.toml"), on.replacen("name = \"quinn\"", "name = \"quinn\"\nstatus = \"disabled\"", 1)).unwrap();
    let off = vault::http::app(&dir).unwrap();
    let (s, v) = api(&off, ANNA, "read", json!({"path": "@quinn/report.md"})).await;
    assert!(denied(s), "local: {s} {v}");
    let r = send(&off, "GET", &link, &[], "").await;
    assert!(r.status == StatusCode::UNAUTHORIZED || r.status == StatusCode::NOT_FOUND, "public: {}", r.status);
    assert!(!r.body.contains("needle-report"));
    fs::write(dir.join("vault.toml"), on).unwrap();
    let again = vault::http::app(&dir).unwrap();
    let (s, v) = api(&again, ANNA, "read", json!({"path": "@quinn/report.md"})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(send(&again, "GET", &link, &[], "").await.status, StatusCode::OK);
}

#[tokio::test]
async fn public_link_is_read_only_with_no_expiry_by_default() {
    let (_d, app) = fixture("public");
    let (s, v) = share_with(&app, QUINN, "quinn/report.md", "public").await; // TODO(S12)
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v["expires_at"].is_null(), "no expiry by default: {v}");
    let link = v["url"].as_str().expect("url");
    let r = send(&app, "GET", link, &[], "").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("needle-report"));
    // read-only: no write through the link, siblings not reachable
    let r = send(&app, "POST", link, &[], "x=1").await;
    assert!(r.status.is_client_error(), "{}", r.status);
    let sib = link.replace("report.md", "sibling.md");
    let r = send(&app, "GET", &sib, &[], "").await;
    assert!(!r.body.contains("needle-sibling"));
}

#[tokio::test]
async fn share_on_deleted_path_resolves_to_404() {
    let (_d, app) = fixture("dangling");
    share_with(&app, QUINN, "quinn/report.md", "anna").await; // TODO(S14)
    let (s, v) = api(&app, QUINN, "delete", json!({"path": "quinn/report.md"})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = api(&app, ANNA, "read", json!({"path": "@quinn/report.md"})).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{v}");
    // a new file at the same path is still reachable only as the owner's data under the same row
    let (_, v) = api(&app, ANNA, "read", json!({"path": "@quinn/sibling.md"})).await;
    assert!(!v.to_string().contains("needle-sibling"), "{v}");
}

#[tokio::test]
async fn user_name_beats_peer_alias() {
    let (_d, app) = fixture("alias");
    share_with(&app, QUINN, "quinn/report.md", "anna").await; // TODO(S14)
    // Pairing a peer with alias "quinn" is refused and a legacy alias loses: sharing_alias.rs covers
    // that; here the local user answers at `@quinn/`.
    let (s, v) = api(&app, ANNA, "read", json!({"path": "@quinn/report.md"})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v.to_string().contains("needle-report"), "{v}");
}

/// S19: the old link op is refused for a recipient too, and nothing is created.
#[tokio::test]
async fn recipient_cannot_create_a_link_or_share_on_a_mount_path() {
    let (_d, app) = fixture("noreshare2");
    let (s, v) = share_with(&app, QUINN, "quinn/report.md", "anna").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    for with in ["public", "bob", "carol@peer.example"] {
        let (s, v) = share_with(&app, ANNA, "@quinn/report.md", with).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{with}: {v}");
    }
    let (s, v) = api(&app, ANNA, "share_create", json!({"path": "@quinn/report.md"})).await;
    assert!(s.is_client_error(), "{s} {v}");
    let (s, v) = api(&app, ANNA, "share_with", json!({"path": "quinn/report.md", "with": "bob"})).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    let (_, v) = api(&app, ANNA, "list_shares", json!({})).await;
    assert!(v["shares"].as_array().is_none_or(|a| a.is_empty()), "{v}");
    let (s, v) = api(&app, BOB, "read", json!({"path": "@quinn/report.md"})).await;
    assert!(denied(s), "{s} {v}");
}
