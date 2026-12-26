//! S17: a logged-in local recipient browses a share in the HTML viewer at `/view/@<owner>/<path>`.
//! Read only; unshared paths look exactly like missing ones; unknown `@x` still goes to the peer layer.
use crate::common;

use std::fs;

use axum::{http::StatusCode, Router};
use common::{cookie_header, login, send, test_root};
use vault::config::Access;
use vault::user_shares::UserShares;

const PW: &str = "correct-horse-battery";

fn fixture(name: &str) -> (std::path::PathBuf, Router) {
    let dir = test_root().join(format!("svm-{name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("notes")).unwrap();
    let h = vault::auth::hash_password(PW).unwrap();
    let cfg = format!(
        r#"trust_proxy = ["127.0.0.1"]

[[users]]
name = "nick"
password_hash = "{h}"
grants = [{{ folder = "nick", access = "readwrite" }}]

[[users]]
name = "ann"
password_hash = "{h}"
grants = [{{ folder = "ann", access = "readwrite" }}]

[[users]]
name = "bob"
password_hash = "{h}"
grants = [{{ folder = "bob", access = "readwrite" }}]
"#
    );
    fs::write(dir.join("vault.toml"), cfg).unwrap();
    common::seed(&dir, "nick/plans/a.md", "---\ntitle: Plan A\n---\nneedle-plan-a body\n");
    common::seed(&dir, "nick/plans/deep/d.md", "deep needle-deep\n");
    common::seed(&dir, "nick/secret.md", "needle-secret\n");
    common::seed(&dir, "nick/other/o.md", "needle-other\n");
    common::seed(&dir, "ann/own.md", "ann own\n");
    let app = vault::http::app(&dir).unwrap();
    (dir, app)
}

fn share(dir: &std::path::Path, path: &str, grantee: &str) -> String {
    let mut t = UserShares::load(dir).unwrap();
    let id = t.add("nick", path, grantee, Access::Read, 10).unwrap();
    t.save(dir).unwrap();
    id
}

async fn get(app: &Router, ck: &str, uri: &str) -> common::Resp {
    send(app, "GET", uri, &[cookie_header(ck)], "").await
}

#[tokio::test]
async fn shared_note_renders_read_only() {
    let (dir, app) = fixture("note");
    share(&dir, "nick/plans", "ann");
    let ann = login(&app, "ann", PW, "10.0.0.1").await;
    let r = get(&app, &ann, "/view/@nick/plans/a.md").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.contains("needle-plan-a"));
    assert!(r.body.contains("Plan A"));
    // read only: the page's only form is the logout form (+ the search form); no edit controls
    for bad in ["<textarea", "type=\"file\"", "action=\"/edit", "action=\"/save", "action=\"/delete", "action=\"/move", "contenteditable", ">Edit<", ">Delete<", ">Save<"] {
        assert!(!r.body.contains(bad), "edit control {bad} in page");
    }
    for form in r.body.split("<form").skip(1) {
        let action = form.split("action=\"").nth(1).and_then(|s| s.split('"').next()).unwrap_or("");
        assert!(action == "/search" || action == "/logout", "unexpected form action {action}");
    }
    // links inside the page stay inside the mount
    assert!(r.body.contains("/view/@nick/plans/a.md?raw=1"), "raw link: {}", r.body);
    let raw = get(&app, &ann, "/view/@nick/plans/a.md?raw=1").await;
    assert_eq!(raw.status, StatusCode::OK);
    assert!(raw.body.contains("needle-plan-a"));
    // case-insensitive owner name
    let up = get(&app, &ann, "/view/@NICK/plans/a.md").await;
    assert_eq!(up.status, StatusCode::OK);
}

#[tokio::test]
async fn folder_listing_is_limited_to_shared_entries() {
    let (dir, app) = fixture("folder");
    share(&dir, "nick/plans", "ann");
    share(&dir, "nick/other/o.md", "ann");
    let ann = login(&app, "ann", PW, "10.0.0.1").await;
    let r = get(&app, &ann, "/view/@nick/").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.contains("plans") && r.body.contains("other"));
    assert!(r.body.contains("href=\"/view/@nick/plans/\""), "{}", r.body);
    assert!(!r.body.contains("secret.md"), "unshared sibling listed");
    let p = get(&app, &ann, "/view/@nick/plans/").await;
    assert_eq!(p.status, StatusCode::OK);
    assert!(p.body.contains("a.md") && p.body.contains("deep"));
    let o = get(&app, &ann, "/view/@nick/other/").await;
    assert_eq!(o.status, StatusCode::OK);
    assert!(o.body.contains("o.md"));
    assert!(!o.body.contains("needle-"));
}

#[tokio::test]
async fn unshared_path_looks_like_a_missing_note() {
    let (dir, app) = fixture("unshared");
    share(&dir, "nick/plans", "ann");
    let ann = login(&app, "ann", PW, "10.0.0.1").await;
    let missing = get(&app, &ann, "/view/@nick/plans/nope.md").await;
    for uri in ["/view/@nick/secret.md", "/view/@nick/secret.md?raw=1", "/view/@nick/other/", "/view/@nick/other/o.md"] {
        let r = get(&app, &ann, uri).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{uri}");
        assert_eq!(r.body, missing.body, "{uri} differs from a missing note");
        assert!(!r.body.contains("needle-"));
    }
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn revoked_row_is_not_found() {
    let (dir, app) = fixture("revoked");
    let id = share(&dir, "nick/plans", "ann");
    let ann = login(&app, "ann", PW, "10.0.0.1").await;
    assert_eq!(get(&app, &ann, "/view/@nick/plans/a.md").await.status, StatusCode::OK);
    let mut t = UserShares::load(&dir).unwrap();
    assert!(t.revoke(&id, "nick", 20));
    t.save(&dir).unwrap();
    for uri in ["/view/@nick/plans/a.md", "/view/@nick/plans/", "/view/@nick/"] {
        assert_eq!(get(&app, &ann, uri).await.status, StatusCode::NOT_FOUND, "{uri}");
    }
}

#[tokio::test]
async fn unknown_peer_alias_falls_through_to_peer_behaviour() {
    let (dir, app) = fixture("peer");
    share(&dir, "nick/plans", "ann");
    let ann = login(&app, "ann", PW, "10.0.0.1").await;
    // not a local user: the old peer path answers (no peers configured: the usual not-found page)
    let r = get(&app, &ann, "/view/@bob/x.md").await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.body);
    assert!(!r.body.contains("needle-"));
}

#[tokio::test]
async fn post_edit_on_a_mount_path_is_refused() {
    let (dir, app) = fixture("post");
    share(&dir, "nick/plans", "ann");
    let ann = login(&app, "ann", PW, "10.0.0.1").await;
    for uri in ["/view/@nick/plans/a.md", "/view/@nick/plans/new.md", "/edit/@nick/plans/a.md"] {
        for method in ["POST", "PUT", "DELETE"] {
            let r = send(&app, method, uri, &[cookie_header(&ann)], "body=hacked").await;
            assert!(r.status.is_client_error(), "{method} {uri}: {}", r.status);
        }
    }
    assert!(!dir.join("notes/nick/plans/new.md").exists());
    let a = fs::read_to_string(dir.join("notes/nick/plans/a.md")).unwrap();
    assert!(a.contains("needle-plan-a"));
}

#[tokio::test]
async fn logged_out_is_sent_to_login() {
    let (dir, app) = fixture("anon");
    share(&dir, "nick/plans", "ann");
    let r = send(&app, "GET", "/view/@nick/plans/a.md", &[], "").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(r.header("location").starts_with("/login"));
    assert!(!r.body.contains("needle-"));
}

#[tokio::test]
async fn non_grantee_gets_nothing_through_the_mount() {
    let (dir, app) = fixture("others");
    share(&dir, "nick/plans", "ann");
    let bob = login(&app, "bob", PW, "10.0.0.3").await;
    for uri in ["/view/@nick/plans/a.md", "/view/@nick/plans/", "/view/@nick/"] {
        let r = get(&app, &bob, uri).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{uri}");
        assert!(!r.body.contains("needle-"));
    }
}
