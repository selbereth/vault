//! S45: a share link for a single non-.md file is served by the link viewer, read only.
use crate::common;

use std::{fs, sync::Arc};

use axum::http::StatusCode;
use common::{send, test_root, CSRF};

const PW: &str = "correct-horse-battery";

#[tokio::test]
async fn single_file_link_serves_only_that_file_and_revokes() {
    let dir = test_root().join("sfl-main");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("notes")).unwrap();
    let h = vault::auth::hash_password(PW).unwrap();
    fs::write(
        dir.join("vault.toml"),
        format!("trust_proxy = [\"127.0.0.1\"]\n\n[[users]]\nname = \"quinn\"\npassword_hash = \"{h}\"\ngrants = [{{ folder = \"quinn\", access = \"readwrite\" }}]\n"),
    )
    .unwrap();
    common::seed(&dir, "quinn/pics/a.png", "PNGDATA-a");
    common::seed(&dir, "quinn/pics/b.png", "PNGDATA-b");
    common::seed(&dir, "quinn/pics/n.md", "note body\n");
    common::seed(&dir, "quinn/pics/x.bin", "BIN");
    let (a, _) = vault::http::app_with_state(&dir, Arc::new(vault::peer::limits::SystemClock)).unwrap();
    let sess = common::login(&a, "quinn", PW, "10.37.0.1").await;
    let hd = vec![
        ("cookie", format!("vault_csrf={CSRF}; {sess}")),
        ("x-forwarded-for", "10.37.0.1".to_string()),
        ("content-type", "application/x-www-form-urlencoded".to_string()),
    ];
    let make = |p: &'static str| {
        let a = a.clone();
        let hd = hd.clone();
        async move {
            let r = send(&a, "POST", "/account/shares", &hd, &format!("csrf={CSRF}&path={p}&mode=public&with=&days=")).await;
            assert_eq!(r.status, StatusCode::OK, "{}", r.body);
            let i = r.body.find("share=shl_").expect("link shown");
            r.body[i + 6..].chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-').collect::<String>()
        }
    };
    let secret = make("quinn%2Fpics%2Fa.png").await;
    let bin = make("quinn%2Fpics%2Fx.bin").await;
    let anon = vec![("x-forwarded-for", "10.37.9.9".to_string())];
    let r = send(&a, "GET", &format!("/view/quinn/pics/a.png?share={secret}"), &anon, "").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body, "PNGDATA-a");
    assert_eq!(r.headers["content-type"], "image/png");
    assert_eq!(r.headers["x-content-type-options"], "nosniff");
    assert!(r.headers["content-disposition"].to_str().unwrap().starts_with("inline"));
    // unknown type: download
    let r = send(&a, "GET", &format!("/view/quinn/pics/x.bin?share={bin}"), &anon, "").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.headers["content-type"], "application/octet-stream");
    assert!(r.headers["content-disposition"].to_str().unwrap().starts_with("attachment"));
    // siblings, the folder, and raw variants through the same secret are refused
    for p in ["quinn/pics/b.png", "quinn/pics/n.md", "quinn/pics/", "quinn/", "quinn/pics/b.png?raw=1"] {
        let sep = if p.contains('?') { '&' } else { '?' };
        let r = send(&a, "GET", &format!("/view/{p}{sep}share={secret}"), &anon, "").await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{p}: {}", r.body);
    }
    // read only
    let r = send(&a, "POST", &format!("/view/quinn/pics/a.png?share={secret}"), &anon, "x=1").await;
    assert_ne!(r.status, StatusCode::OK);
    // revoke: list page, then revoke the png link by its id
    let page = send(&a, "GET", "/account/shares", &hd, "").await;
    let ids: Vec<String> = page.body.match_indices("name=\"id\" value=\"").map(|(i, m)| {
        let rest = &page.body[i + m.len()..];
        rest[..rest.find('"').unwrap()].to_string()
    }).collect();
    assert!(!ids.is_empty());
    for id in ids {
        let r = send(&a, "POST", "/account/shares/revoke", &hd, &format!("csrf={CSRF}&id={id}")).await;
        assert!(r.status.is_redirection() || r.status == StatusCode::OK, "{}", r.body);
    }
    let r = send(&a, "GET", &format!("/view/quinn/pics/a.png?share={secret}"), &anon, "").await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}
