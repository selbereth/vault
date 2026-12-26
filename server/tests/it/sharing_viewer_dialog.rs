//! S35: the share dialog in the viewer, `/account/shares`. Logged-in users share a path of their own
//! home with a local user, `name@host` or the public, list their shares, revoke them, and see what
//! was shared with them. Calls go through `user_share_ops`.
use crate::common;

use std::{fs, sync::Arc};

use axum::{http::StatusCode, Router};
use common::{send, test_root, Resp, CSRF};
use vault::config::Access;
use vault::user_shares::UserShares;

const PW: &str = "correct-horse-battery";

/// The real app (`http.rs` serves the share routes).
fn fixture(name: &str) -> (std::path::PathBuf, Router) {
    let dir = test_root().join(format!("svd-{name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("notes")).unwrap();
    let h = vault::auth::hash_password(PW).unwrap();
    let cfg = format!(
        r#"trust_proxy = ["127.0.0.1"]

[[users]]
name = "quinn"
password_hash = "{h}"
grants = [{{ folder = "quinn", access = "readwrite" }}]

[[users]]
name = "ann"
password_hash = "{h}"
grants = [{{ folder = "ann", access = "readwrite" }}]

[[users]]
name = "root"
role = "admin"
password_hash = "{h}"
grants = [{{ folder = "root", access = "readwrite" }}]
"#
    );
    fs::write(dir.join("vault.toml"), cfg).unwrap();
    common::seed(&dir, "quinn/plans/a.md", "---\ntitle: Plan A\n---\nplan body\n");
    common::seed(&dir, "quinn/secret.md", "secret body\n");
    common::seed(&dir, "ann/own.md", "ann own\n");
    common::seed(&dir, "root/r.md", "root note\n");
    let (app, _state) = vault::http::app_with_state(&dir, Arc::new(vault::peer::limits::SystemClock)).unwrap();
    (dir, app)
}

fn hs(session: &str, ip: &str) -> Vec<(&'static str, String)> {
    let cookie = if session.is_empty() { format!("vault_csrf={CSRF}") } else { format!("vault_csrf={CSRF}; {session}") };
    vec![("cookie", cookie), ("x-forwarded-for", ip.to_string()), ("content-type", "application/x-www-form-urlencoded".to_string())]
}

async fn get(app: &Router, session: &str, uri: &str) -> Resp {
    send(app, "GET", uri, &hs(session, "10.35.0.1"), "").await
}

async fn post(app: &Router, session: &str, uri: &str, body: &str) -> Resp {
    send(app, "POST", uri, &hs(session, "10.35.0.1"), &format!("csrf={CSRF}&{body}")).await
}

fn enc(s: &str) -> String {
    vault::render::encode_path(s)
}

/// Id of the revoke form for the row whose `with` column holds `with`, from the page HTML.
fn first_share_id(body: &str) -> String {
    let i = body.find("name=\"id\" value=\"").expect("a revoke form");
    let rest = &body[i + "name=\"id\" value=\"".len()..];
    rest[..rest.find('"').unwrap()].to_string()
}

#[tokio::test]
async fn page_requires_login() {
    let (_d, app) = fixture("login");
    let r = send(&app, "GET", "/account/shares", &[], "").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(r.header("location").starts_with("/login"), "{}", r.header("location"));
    let r = send(&app, "POST", "/account/shares", &hs("", "10.35.0.2"), &format!("csrf={CSRF}&path=quinn/plans&with=ann")).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let r = send(&app, "POST", "/account/shares/revoke", &hs("", "10.35.0.2"), &format!("csrf={CSRF}&id=us_x")).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn page_shows_form_prefilled_and_read_only_note() {
    let (_d, app) = fixture("form");
    let quinn = common::login(&app, "quinn", PW, "10.35.1.1").await;
    let r = get(&app, &quinn, "/account/shares?path=quinn%2Fplans").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.contains("Share a file or folder"));
    assert!(r.body.contains("value=\"quinn/plans\""), "{}", r.body);
    assert!(r.body.contains("Anyone with the link"));
    assert!(r.body.to_lowercase().contains("read only") || r.body.to_lowercase().contains("read-only"));
    assert!(r.body.contains("name=\"csrf\""));
    assert!(r.body.contains("My shares") && r.body.contains("Shared with me"));
}

#[tokio::test]
async fn local_share_appears_in_both_tables() {
    let (_d, app) = fixture("local");
    let quinn = common::login(&app, "quinn", PW, "10.35.2.1").await;
    let ann = common::login(&app, "ann", PW, "10.35.2.2").await;
    let r = post(&app, &quinn, "/account/shares", "path=quinn%2Fplans&mode=user&with=ann&days=").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.contains("role=\"status\""), "{}", r.body);
    let r = get(&app, &quinn, "/account/shares").await;
    assert!(r.body.contains("quinn/plans") && r.body.contains("ann") && r.body.contains("local"), "{}", r.body);
    assert!(r.body.contains("action=\"/account/shares/revoke\""));
    let r = get(&app, &ann, "/account/shares").await;
    assert!(r.body.contains("quinn") && r.body.contains(&format!("/view/@{}", enc("quinn/plans"))), "{}", r.body);
    // the recipient sees no revoke button for it
    assert!(!r.body.contains("action=\"/account/shares/revoke\""), "{}", r.body);
    // ann follows the link
    let v = get(&app, &ann, "/view/@quinn/plans").await;
    assert_eq!(v.status, StatusCode::OK, "{}", v.body);
}

#[tokio::test]
async fn post_without_csrf_is_refused() {
    let (dir, app) = fixture("csrf");
    let quinn = common::login(&app, "quinn", PW, "10.35.3.1").await;
    let r = send(&app, "POST", "/account/shares", &hs(&quinn, "10.35.3.1"), "csrf=wrong&path=quinn%2Fplans&with=ann").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    let r = send(&app, "POST", "/account/shares", &hs(&quinn, "10.35.3.1"), "path=quinn%2Fplans&with=ann").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    // a cross-site Origin is refused too
    let mut h = hs(&quinn, "10.35.3.1");
    h.push(("origin", "https://evil.example".to_string()));
    let r = send(&app, "POST", "/account/shares", &h, &format!("csrf={CSRF}&path=quinn%2Fplans&with=ann")).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    assert!(UserShares::load(&dir).unwrap().list_by_owner("quinn").is_empty(), "no row may exist");
    let r = send(&app, "POST", "/account/shares/revoke", &hs(&quinn, "10.35.3.1"), "csrf=wrong&id=us_x").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn public_share_shows_link_once() {
    let (_d, app) = fixture("public");
    let quinn = common::login(&app, "quinn", PW, "10.35.4.1").await;
    let r = post(&app, &quinn, "/account/shares", "path=quinn%2Fplans%2Fa.md&mode=public&with=&days=").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let i = r.body.find("share=shl_").expect("link with secret shown after creation");
    let secret: String = r.body[i + 6..].chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-').collect();
    assert!(secret.starts_with("shl_") && secret.len() > 30, "{secret}");
    // (Reading through such a link is covered by sharing_session_link.rs.)
    // Never again in the list.
    let r = get(&app, &quinn, "/account/shares").await;
    assert!(!r.body.contains(&secret), "secret shown again");
    assert!(r.body.contains("public") && r.body.contains("quinn/plans/a.md"), "{}", r.body);
}

#[tokio::test]
async fn revoke_works_and_foreign_ids_do_not() {
    let (_d, app) = fixture("revoke");
    let quinn = common::login(&app, "quinn", PW, "10.35.5.1").await;
    let ann = common::login(&app, "ann", PW, "10.35.5.2").await;
    post(&app, &quinn, "/account/shares", "path=quinn%2Fplans&mode=user&with=ann").await;
    let page = get(&app, &quinn, "/account/shares").await;
    let id = first_share_id(&page.body);
    assert!(id.starts_with("us_"), "{id}");
    // ann cannot revoke quinn's row
    let r = post(&app, &ann, "/account/shares/revoke", &format!("id={id}")).await;
    assert!(r.body.contains("role=\"alert\""), "{}", r.body);
    assert_eq!(get(&app, &ann, "/view/@quinn/plans").await.status, StatusCode::OK);
    // quinn can
    let r = post(&app, &quinn, "/account/shares/revoke", &format!("id={id}")).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.contains("role=\"status\""), "{}", r.body);
    assert!(r.body.contains("revoked"), "{}", r.body);
    assert_eq!(get(&app, &ann, "/view/@quinn/plans").await.status, StatusCode::NOT_FOUND);
    let r = get(&app, &ann, "/account/shares").await;
    assert!(!r.body.contains(&format!("/view/@{}", enc("quinn/plans"))), "{}", r.body);
}

#[tokio::test]
async fn errors_are_plain_and_text_is_escaped() {
    let (dir, app) = fixture("escape");
    let quinn = common::login(&app, "quinn", PW, "10.35.6.1").await;
    // a path outside the user's home is refused with a plain message, the input is echoed escaped
    let r = post(&app, &quinn, "/account/shares", "path=ann%2F%3Cscript%3Ealert(1)%3C%2Fscript%3E&mode=user&with=ann").await;
    assert!(r.body.contains("role=\"alert\""), "{}", r.body);
    assert!(!r.body.contains("<script>alert"), "{}", r.body);
    assert!(!r.body.contains("panicked") && !r.body.contains("stack backtrace"));
    // unknown user and bad days are plain errors
    let r = post(&app, &quinn, "/account/shares", "path=quinn%2Fplans&mode=user&with=nobody").await;
    assert!(r.body.contains("role=\"alert\""), "{}", r.body);
    let r = post(&app, &quinn, "/account/shares", "path=quinn%2Fplans&mode=user&with=ann&days=abc").await;
    assert!(r.body.contains("role=\"alert\""), "{}", r.body);
    // a stored row with markup in its path and grantee text is escaped in both tables
    let mut t = UserShares::load(&dir).unwrap();
    t.add("quinn", "quinn/<script>x</script>", "ann", Access::Read, 10).unwrap();
    t.save(&dir).unwrap();
    let ann = common::login(&app, "ann", PW, "10.35.6.2").await;
    for (s, who) in [(&quinn, "owner"), (&ann, "recipient")] {
        let r = get(&app, s, "/account/shares?path=%3Cscript%3Ealert(2)%3C%2Fscript%3E").await;
        assert_eq!(r.status, StatusCode::OK);
        assert!(!r.body.contains("<script>"), "{who}: raw script tag in page: {}", r.body);
        if who == "owner" {
            assert!(r.body.contains("&lt;script&gt;x"), "{}", r.body);
        }
    }
}

#[tokio::test]
async fn admin_sees_only_own_shares() {
    let (_d, app) = fixture("admin");
    let quinn = common::login(&app, "quinn", PW, "10.35.7.1").await;
    let root = common::login(&app, "root", PW, "10.35.7.2").await;
    post(&app, &quinn, "/account/shares", "path=quinn%2Fplans&mode=user&with=ann").await;
    post(&app, &quinn, "/account/shares", "path=quinn%2Fplans%2Fa.md&mode=public&with=").await;
    let r = get(&app, &root, "/account/shares").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(!r.body.contains("quinn/plans"), "{}", r.body);
    assert!(!r.body.contains("action=\"/account/shares/revoke\""), "{}", r.body);
    // the admin's own share shows
    let r = post(&app, &root, "/account/shares", "path=root%2Fr.md&mode=user&with=ann").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let r = get(&app, &root, "/account/shares").await;
    assert!(r.body.contains("root/r.md") && !r.body.contains("quinn/plans"), "{}", r.body);
}

#[tokio::test]
async fn links_from_account_and_note_pages() {
    let (dir, app) = fixture("links");
    let quinn = common::login(&app, "quinn", PW, "10.35.8.1").await;
    let ann = common::login(&app, "ann", PW, "10.35.8.2").await;
    let r = get(&app, &quinn, "/account").await;
    assert!(r.body.contains("href=\"/account/shares\""), "{}", r.body);
    let r = get(&app, &quinn, "/view/quinn/plans/a.md").await;
    assert!(r.body.contains(&format!("href=\"/account/shares?path={}\"", enc("quinn/plans/a.md"))), "{}", r.body);
    // not on a note the viewer does not own (a share mounted for the recipient)
    let mut t = UserShares::load(&dir).unwrap();
    t.add("quinn", "quinn/plans", "ann", Access::Read, 10).unwrap();
    t.save(&dir).unwrap();
    let r = get(&app, &ann, "/view/@quinn/plans/a.md").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(!r.body.contains("/account/shares"), "{}", r.body);
}
