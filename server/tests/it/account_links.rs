//! The account pages share one sidebar (`view::account_side`): every user setting page, the current
//! one marked, a way back to notes, and no folder tree. Note pages keep the folder tree.
use crate::common::*;

use axum::http::StatusCode;

fn nav_marks(body: &str) -> Vec<String> {
    // The hrefs of the links carrying aria-current.
    body.split("<a href=\"").skip(1).filter_map(|s| {
        let (href, rest) = s.split_once('"')?;
        rest.contains("aria-current=\"page\"").then(|| href.to_string())
    }).collect()
}

#[tokio::test]
async fn every_account_page_has_the_account_nav_and_no_folder_tree() {
    let dir = web_setup("account_links");
    // An admin, for the admin-only entry.
    let h = vault::auth::hash_password(PW).unwrap();
    let cfg = std::fs::read_to_string(dir.join("vault.toml")).unwrap();
    let morgan = format!("\n[[users]]\nname = \"morgan\"\nrole = \"admin\"\npassword_hash = \"{h}\"\ngrants = [{{ folder = \"\", access = \"readwrite\" }}]\n");
    std::fs::write(dir.join("vault.toml"), format!("{cfg}{morgan}")).unwrap();
    let app = vault::http::app(&dir).unwrap();
    let alice = login(&app, "alice", PW, "10.90.0.1").await;
    let hs = vec![("cookie", format!("vault_csrf={CSRF}; {alice}")), ("x-forwarded-for", "10.90.0.1".to_string())];

    // A hook, so the secret page has something to show.
    let body = format!("csrf={CSRF}&name=mail&folders=projects&url=https%3A%2F%2Fhooks.example.com%2Fa");
    let mut post = hs.clone();
    post.push(("content-type", "application/x-www-form-urlencoded".to_string()));
    let made = send(&app, "POST", "/account/hooks", &post, &body).await;
    assert!(made.body.contains("Hook saved."), "hook not created: {}", made.body);

    let cases = [
        ("/account", "/account"),
        ("/account/shares", "/account/shares"),
        ("/account/hooks", "/account/hooks"),
        ("/account/hooks/secret/mail", "/account/hooks"),
        ("/account/schemas", "/account/schemas"),
        ("/account/access", "/account/access"),
        ("/access", "/access"),
    ];
    for (page, current) in cases {
        let r = send(&app, "GET", page, &hs, "").await;
        assert_eq!(r.status, StatusCode::OK, "{page}: {}", r.body);
        assert!(r.body.contains("<nav class=\"account-nav\" aria-label=\"Account\">"), "{page} lacks the account nav");
        assert!(!r.body.contains("aria-label=\"Folders\""), "{page} still shows the folder tree");
        assert!(r.body.contains("href=\"/view/\">← Back to notes</a>"), "{page} lacks a way back to notes");
        for link in [
            "/account/shares\"",
            ">Shares</a>",
            ">Hooks and secrets</a>",
            ">Note rules</a>",
            ">Ask another server for access</a>",
            ">Requests to you</a>",
        ] {
            assert!(r.body.contains(link), "{page} lacks {link}");
        }
        assert!(!r.body.contains("/admin/users"), "{page}: a member must not see the admin entry");
        assert_eq!(nav_marks(&r.body), vec![current.to_string()], "{page}: current page marked");
    }
    // Admins also see Users in the account nav.
    let morgan = login(&app, "morgan", PW, "10.90.0.2").await;
    let acc = send(&app, "GET", "/account", &[("cookie", format!("vault_csrf={CSRF}; {morgan}")), ("x-forwarded-for", "10.90.0.2".to_string())], "").await;
    assert!(acc.body.contains("href=\"/admin/users\">Users</a>"), "admin entry missing");

    // Note pages keep the folder tree and get no account nav.
    let notes = send(&app, "GET", "/view/", &hs, "").await;
    assert_eq!(notes.status, StatusCode::OK);
    assert!(notes.body.contains("aria-label=\"Folders\""), "notes lost the folder tree");
    assert!(!notes.body.contains("account-nav"), "notes show the account nav");
}
