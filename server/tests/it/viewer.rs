use crate::common;

use axum::http::StatusCode;
use common::{cookie_header, login, send, web_setup, ALICE, PW};

#[tokio::test]
async fn each_user_sees_only_their_own_folders_in_view_and_search() {
    let dir = web_setup("view_isolation");
    let app = vault::http::app(&dir).unwrap();
    let alice = login(&app, "alice", PW, "10.5.0.1").await;
    let bob = login(&app, "bob", PW, "10.5.0.2").await;

    let root = send(&app, "GET", "/view/", &[cookie_header(&alice)], "").await;
    assert_eq!(root.status, StatusCode::OK);
    assert!(root.body.contains("projects/"), "{}", root.body);
    assert!(!root.body.contains("shared/") && !root.body.contains("secret"), "{}", root.body);

    let bob_root = send(&app, "GET", "/view/", &[cookie_header(&bob)], "").await;
    assert!(bob_root.body.contains("shared/") && !bob_root.body.contains("projects/"), "{}", bob_root.body);

    // Direct URLs outside the grant look exactly like missing notes.
    let r = send(&app, "GET", "/view/secret/s.md", &[cookie_header(&alice)], "").await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert!(!r.body.contains("classified"));
    let r = send(&app, "GET", "/view/projects/a.md", &[cookie_header(&bob)], "").await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert!(!r.body.contains("alpha body"));
    let r = send(&app, "GET", "/view/secret/", &[cookie_header(&alice)], "").await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    let s = send(&app, "GET", "/search?q=needle", &[cookie_header(&alice)], "").await;
    assert!(s.body.contains("needle-alpha") || s.body.contains("alpha"), "{}", s.body);
    assert!(!s.body.contains("needle-bee") && !s.body.contains("needle-secret"), "{}", s.body);
    let s = send(&app, "GET", "/search?q=needle", &[cookie_header(&bob)], "").await;
    assert!(!s.body.contains("needle-alpha") && !s.body.contains("needle-secret"), "{}", s.body);
    assert!(s.body.contains("needle-bee") || s.body.contains("bee body"), "{}", s.body);
}

#[tokio::test]
async fn anonymous_visitors_are_sent_to_login() {
    let dir = web_setup("view_anon");
    let app = vault::http::app(&dir).unwrap();
    for uri in ["/view/", "/view/projects/a.md", "/search?q=alpha", "/view/projects/a.md?raw=1"] {
        let r = send(&app, "GET", uri, &[], "").await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{uri}");
        assert!(r.header("location").starts_with("/login"), "{uri}: {}", r.header("location"));
        assert!(!r.body.contains("alpha body"));
    }
}

#[tokio::test]
async fn wikilink_to_an_ungranted_note_does_not_leak() {
    let dir = web_setup("view_wikilink_leak");
    common::seed(&dir, "projects/links.md", "Plain [[s]], [[b|bee]], [[secret/s]] and [[a|alpha]].\n");
    let app = vault::http::app(&dir).unwrap();
    let alice = login(&app, "alice", PW, "10.5.0.3").await;
    let r = send(&app, "GET", "/view/projects/links.md", &[cookie_header(&alice)], "").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("wiki-missing"), "{}", r.body);
    assert!(!r.body.contains("/view/secret") && !r.body.contains("/view/shared"), "{}", r.body);
    assert!(!r.body.contains("classified") && !r.body.contains("bee body"), "{}", r.body);
    // The visible target still links.
    assert!(r.body.contains("href=\"/view/projects/a.md\""), "{}", r.body);
}

#[tokio::test]
async fn raw_html_is_escaped_and_headers_are_strict() {
    let dir = web_setup("view_xss");
    common::seed(
        &dir,
        "projects/x.md",
        "<script>alert('xss')</script>\n\n<img src=x onerror=alert(2)>\n\n[click](javascript:alert(3))\n",
    );
    let app = vault::http::app(&dir).unwrap();
    let alice = login(&app, "alice", PW, "10.5.0.4").await;
    let r = send(&app, "GET", "/view/projects/x.md", &[cookie_header(&alice)], "").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(!r.body.contains("<script>alert"), "{}", r.body);
    assert!(!r.body.contains("<img src=x"), "{}", r.body);
    assert!(!r.body.contains("href=\"javascript"), "{}", r.body);
    assert!(r.body.contains("&lt;script&gt;"), "{}", r.body);

    let csp = r.header("content-security-policy");
    assert!(csp.contains("default-src 'self'"), "{csp}");
    assert!(csp.contains("script-src 'sha256-"), "signed-in page: only the refresh script hash, {csp}");
    assert!(!csp.contains("unsafe-inline") && !csp.contains("http"), "{csp}");
    assert_eq!(r.header("x-content-type-options"), "nosniff");
    assert_eq!(r.header("referrer-policy"), "same-origin");
    assert_eq!(r.header("cache-control"), "no-store");
    assert!(r.header("content-type").starts_with("text/html"));
}

#[tokio::test]
async fn login_page_and_css_carry_the_same_policy() {
    let dir = web_setup("view_css");
    let app = vault::http::app(&dir).unwrap();
    let login_page = send(&app, "GET", "/login", &[], "").await;
    assert_eq!(login_page.status, StatusCode::OK);
    assert!(login_page.header("content-security-policy").contains("default-src 'self'"));
    assert!(login_page.body.contains("name=\"csrf\""));
    assert!(!login_page.body.contains("<script"));

    let css = send(&app, "GET", "/static/vault.css", &[], "").await;
    assert!(css.body.contains("prefers-color-scheme: dark"));
    assert!(!css.body.contains("http"), "no external fonts or URLs");
}

#[tokio::test]
async fn raw_switch_returns_plain_text_with_same_auth() {
    let dir = web_setup("view_raw");
    let app = vault::http::app(&dir).unwrap();
    let alice = login(&app, "alice", PW, "10.5.0.5").await;
    let r = send(&app, "GET", "/view/projects/a.md?raw=1", &[cookie_header(&alice)], "").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.header("content-type"), "text/plain; charset=utf-8");
    assert_eq!(r.header("x-content-type-options"), "nosniff");
    assert_eq!(r.body, common::read_raw(&dir, "projects/a.md"));

    let bob = login(&app, "bob", PW, "10.5.0.6").await;
    let r = send(&app, "GET", "/view/projects/a.md?raw=1", &[cookie_header(&bob)], "").await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert!(!r.body.contains("alpha"));
}

#[tokio::test]
async fn folder_and_note_pages_show_frontmatter_and_backlinks() {
    let dir = web_setup("view_pages");
    common::seed(&dir, "projects/fm.md", "---\ntitle: Front Matter\nstatus: open\n---\nBody with [[a]].\n");
    let app = vault::http::app(&dir).unwrap();
    let alice = login(&app, "alice", PW, "10.5.0.7").await;
    let r = send(&app, "GET", "/view/projects/fm.md", &[cookie_header(&alice)], "").await;
    assert!(r.body.contains("<th>status</th>"), "{}", r.body);
    assert!(r.body.contains("<h1>Front Matter</h1>"), "{}", r.body);
    assert!(r.body.contains("href=\"/view/projects/a.md\""), "{}", r.body);

    let r = send(&app, "GET", "/view/projects/", &[cookie_header(&alice)], "").await;
    assert!(r.body.contains("href=\"/view/projects/fm.md\""), "{}", r.body);

    let r = send(&app, "GET", "/view/projects/a.md", &[cookie_header(&alice)], "").await;
    assert!(r.body.contains("Linked from") && r.body.contains("projects/fm.md"), "{}", r.body);
}

#[tokio::test]
async fn llms_txt_and_skill_md_are_public_and_match_the_tool_list() {
    let dir = web_setup("docs_public");
    let app = vault::http::app(&dir).unwrap();
    for uri in ["/llms.txt", "/skill.md"] {
        let r = send(&app, "GET", uri, &[], "").await;
        assert_eq!(r.status, StatusCode::OK, "{uri}");
        assert!(r.header("content-type").starts_with("text/plain"));
        for name in ["read", "write", "edit", "move", "delete", "search", "share_create", "share_revoke"] {
            assert!(r.body.contains(&format!("`{name}`")), "{uri} lacks {name}");
        }
        assert!(!r.body.contains("vault_at_"), "no tokens in public docs");
    }
    let _ = ALICE;
}

fn script_hash(text: &str) -> String {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use sha2::{Digest, Sha256};
    STANDARD.encode(Sha256::digest(text.as_bytes()))
}

fn script_src(csp: &str) -> &str {
    csp.split(';').map(str::trim).find(|d| d.starts_with("script-src")).unwrap_or("")
}

#[tokio::test]
async fn signed_in_viewer_pages_allow_only_the_refresh_script_by_hash() {
    let dir = web_setup("view_refresh_csp");
    common::seed(&dir, "projects/rf.md", "Refresh me.\n");
    let app = vault::http::app(&dir).unwrap();
    let alice = login(&app, "alice", PW, "10.5.0.8").await;
    for path in ["/view/projects/rf.md", "/view/projects/", "/view/"] {
        let r = send(&app, "GET", path, &[cookie_header(&alice)], "").await;
        assert_eq!(r.status, StatusCode::OK, "{path}");
        assert_eq!(r.body.matches("<script").count(), 1, "{path}: exactly one inline script");
        let inline = r.body.split("<script>").nth(1).and_then(|s| s.split("</script>").next()).expect("inline script");
        let csp = r.header("content-security-policy");
        assert_eq!(script_src(&csp), format!("script-src 'sha256-{}'", script_hash(inline)), "{path}: {csp}");
        assert!(r.body.contains("data-refresh hidden>Refresh</button>"), "{path}");
    }
}

#[tokio::test]
async fn other_pages_and_share_links_keep_script_none() {
    let dir = web_setup("view_csp_others");
    common::seed(&dir, "projects/a.md", "Alpha.\n");
    let app = vault::http::app(&dir).unwrap();
    let alice = login(&app, "alice", PW, "10.5.0.9").await;
    for path in ["/search?q=alpha", "/account", "/account/shares", "/account/hooks", "/access"] {
        let r = send(&app, "GET", path, &[cookie_header(&alice)], "").await;
        assert!(r.status.is_success(), "{path}: {}", r.status);
        assert_eq!(script_src(&r.header("content-security-policy")), "script-src 'none'", "{path}");
        assert!(!r.body.contains("data-refresh"), "{path}");
    }
    // A public share link (no login): read-only, no Refresh script.
    let body = r#"{"path":"projects/a.md"}"#;
    let made = send(
        &app,
        "POST",
        "/api/share_create",
        &[("authorization", format!("Bearer {}", common::ALICE)), ("content-type", "application/json".into())],
        body,
    )
    .await;
    let url = serde_json::from_str::<serde_json::Value>(&made.body).unwrap()["url"].as_str().unwrap().to_string();
    let r = send(&app, "GET", &url, &[], "").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(script_src(&r.header("content-security-policy")), "script-src 'none'");
    assert!(!r.body.contains("data-refresh") && !r.body.contains("<script"), "share page has no script");
}

#[tokio::test]
async fn note_content_with_script_or_handlers_is_never_markup() {
    let dir = web_setup("view_raw_markup");
    common::seed(
        &dir,
        "projects/evil.md",
        "<script>alert(1)</script>\n\n<img src=x onerror=alert(1)>\n\n<b onclick=\"x()\">hi</b>\n\n[x](javascript:alert(1))\n\n<iframe src=\"https://e.example\"></iframe>\n",
    );
    let app = vault::http::app(&dir).unwrap();
    let alice = login(&app, "alice", PW, "10.5.0.10").await;
    let r = send(&app, "GET", "/view/projects/evil.md", &[cookie_header(&alice)], "").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(!r.body.contains("<script>alert"), "{}", r.body);
    assert!(!r.body.contains("<img"), "{}", r.body);
    assert!(!r.body.contains("<b onclick"), "{}", r.body);
    assert!(!r.body.contains("<iframe"), "{}", r.body);
    assert!(!r.body.contains("href=\"javascript:"), "{}", r.body);
    assert_eq!(r.body.matches("<script").count(), 1, "only the Refresh script is markup");
    assert!(r.body.contains("&lt;script&gt;alert(1)&lt;/script&gt;"), "shown as text: {}", r.body);
}
