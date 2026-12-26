//! A public link made from a web session records `session:<user>` as its creator label. It must
//! resolve through the creator user (who must stay active), like a link with no label.
use crate::common;

use std::{fs, sync::Arc};

use axum::{http::StatusCode, Router};
use common::{send, test_root, CSRF};

const PW: &str = "correct-horse-battery";

fn cfg(status: &str) -> String {
    let h = vault::auth::hash_password(PW).unwrap();
    format!(
        "trust_proxy = [\"127.0.0.1\"]\n\n[[users]]\nname = \"quinn\"\n{status}\npassword_hash = \"{h}\"\ngrants = [{{ folder = \"quinn\", access = \"readwrite\" }}]\n"
    )
}

fn app(dir: &std::path::Path) -> Router {
    vault::http::app_with_state(dir, Arc::new(vault::peer::limits::SystemClock)).unwrap().0
}

#[tokio::test]
async fn session_made_public_link_reads_then_dies_with_creator() {
    let dir = test_root().join("ssl-main");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("notes")).unwrap();
    fs::write(dir.join("vault.toml"), cfg("")).unwrap();
    common::seed(&dir, "quinn/plans/a.md", "plan body\n");
    common::seed(&dir, "quinn/plans/b.md", "other body\n");
    common::seed(&dir, "quinn/c.md", "outside body\n");
    let a = app(&dir);
    let sess = common::login(&a, "quinn", PW, "10.36.0.1").await;
    let h = vec![
        ("cookie", format!("vault_csrf={CSRF}; {sess}")),
        ("x-forwarded-for", "10.36.0.1".to_string()),
        ("content-type", "application/x-www-form-urlencoded".to_string()),
    ];
    let r = send(&a, "POST", "/account/shares", &h, &format!("csrf={CSRF}&path=quinn%2Fplans%2Fa.md&mode=public&with=&days=")).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let i = r.body.find("share=shl_").expect("link shown");
    let secret: String = r.body[i + 6..].chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-').collect();
    let anon = vec![("x-forwarded-for", "10.36.9.9".to_string())];
    let r = send(&a, "GET", &format!("/view/quinn/plans/a.md?share={secret}"), &anon, "").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.contains("plan body"));
    // scope is unchanged: the sibling stays out
    let r = send(&a, "GET", &format!("/view/quinn/plans/b.md?share={secret}"), &anon, "").await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    // creator disabled: dead
    fs::write(dir.join("vault.toml"), cfg("status = \"disabled\"")).unwrap();
    let a = app(&dir);
    let r = send(&a, "GET", &format!("/view/quinn/plans/a.md?share={secret}"), &anon, "").await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.body);
}
