//! Per-user share files (`shares/<user>.toml`): the split of the old `shares.toml`, fail-closed
//! rules for a damaged or unsplit file, deleting a user, and the file names of peer users.

use crate::common;

use axum::http::StatusCode;
use common::{send, web_setup, ALICE};
use serde_json::Value;
use std::fs;

fn bearer(t: &str) -> (&'static str, String) {
    ("authorization", format!("Bearer {t}"))
}

async fn api(app: &axum::Router, token: &str, op: &str, body: &str) -> (StatusCode, Value) {
    let r = send(app, "POST", &format!("/api/{op}"), &[bearer(token), ("content-type", "application/json".into())], body).await;
    (r.status, serde_json::from_str(&r.body).unwrap_or(Value::Null))
}

async fn alice_link(app: &axum::Router) -> String {
    let (s, v) = api(app, ALICE, "share_create", r#"{"path":"projects/a.md"}"#).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v["url"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn each_user_gets_one_server_written_file() {
    let dir = web_setup("su_files");
    let app = vault::http::app(&dir).unwrap();
    let url = alice_link(&app).await;
    let file = dir.join("shares").join("alice.toml");
    assert!(file.exists(), "shares/alice.toml is written");
    assert!(!dir.join("shares.toml").exists());
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(send(&app, "GET", &url, &[], "").await.status, StatusCode::OK);
}

#[tokio::test]
async fn old_single_file_is_split_and_links_keep_working() {
    let dir = web_setup("su_split");
    let app = vault::http::app(&dir).unwrap();
    let url = alice_link(&app).await;
    // Turn the per-user file back into the old single file (same record format).
    let text = fs::read_to_string(dir.join("shares").join("alice.toml")).unwrap();
    fs::remove_dir_all(dir.join("shares")).unwrap();
    fs::write(dir.join("shares.toml"), text).unwrap();
    assert_eq!(send(&app, "GET", &url, &[], "").await.status, StatusCode::NOT_FOUND, "unsplit: no link works");

    assert_eq!(vault::share::migrate(&dir).unwrap(), 1);
    assert!(!dir.join("shares.toml").exists());
    let names: Vec<String> = fs::read_dir(&dir).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
    assert!(names.iter().any(|n| n.starts_with("shares.toml.migrated-")), "{names:?}");
    assert!(dir.join("shares").join("alice.toml").exists());
    assert_eq!(send(&app, "GET", &url, &[], "").await.status, StatusCode::OK, "same URL still works");
    // Running it again changes nothing.
    assert_eq!(vault::share::migrate(&dir).unwrap(), 0);
    assert_eq!(send(&app, "GET", &url, &[], "").await.status, StatusCode::OK);
}

#[tokio::test]
async fn damaged_file_stops_that_owner_only_and_is_not_overwritten() {
    let dir = web_setup("su_damaged");
    let app = vault::http::app(&dir).unwrap();
    let url = alice_link(&app).await;
    let file = dir.join("shares").join("alice.toml");
    fs::write(&file, "[[shares]]\nid = = =\n").unwrap();
    assert_eq!(send(&app, "GET", &url, &[], "").await.status, StatusCode::NOT_FOUND);
    let (s, _) = api(&app, ALICE, "share_create", r#"{"path":"projects/b.md"}"#).await;
    assert_ne!(s, StatusCode::OK, "no new link over a damaged file");
    assert_eq!(fs::read_to_string(&file).unwrap(), "[[shares]]\nid = = =\n", "the damaged file is kept");
}

#[tokio::test]
async fn deleting_a_user_removes_their_links() {
    let dir = web_setup("su_forget");
    let app = vault::http::app(&dir).unwrap();
    let url = alice_link(&app).await;
    vault::access::forget_user(&dir, "alice", 1_000).expect("forget");
    assert!(!dir.join("shares").join("alice.toml").exists());
    assert_eq!(send(&app, "GET", &url, &[], "").await.status, StatusCode::NOT_FOUND);
}

#[test]
fn a_secret_that_matches_two_records_is_refused() {
    let rec = vault::share::ShareRecord {
        id: "shl_a".into(),
        secret_sha256: vault::config::sha256_hex(b"shl_secret"),
        target: "projects/a.md".into(),
        kind: "note".into(),
        created_by: "alice".into(),
        created_via_token: String::new(),
        created_at: 1,
        expires_at: 0,
        never_expires: true,
        revoked_at: None,
    };
    let mut other = rec.clone();
    other.id = "shl_b".into();
    other.created_by = "bob".into();
    assert!(vault::share::find_active(std::slice::from_ref(&rec), "shl_secret", 5).is_some());
    assert!(vault::share::find_active(&[rec, other], "shl_secret", 5).is_none());
}

#[test]
fn peer_users_get_safe_file_names() {
    use vault::share::{user_file_stem, user_from_stem};
    assert_eq!(user_file_stem("alice").as_deref(), Some("alice"));
    assert_eq!(user_file_stem("alice@vault.example.com").as_deref(), Some("alice~vault.example.com"));
    assert_eq!(user_from_stem("alice~vault.example.com"), "alice@vault.example.com");
    for bad in ["../x", "a@b/c", ".hidden", "a@", "@b", "a b"] {
        assert!(user_file_stem(bad).is_none(), "{bad}");
    }
    // A port is allowed in the host (`:` becomes `+`), and case never makes a second file.
    assert_eq!(user_file_stem("morgan@127.0.0.1:35441").as_deref(), Some("morgan~127.0.0.1+35441"));
    assert_eq!(user_file_stem("Alice").as_deref(), Some("alice"));
    assert_eq!(user_file_stem("ALICE").as_deref(), user_file_stem("alice").as_deref());
}

#[test]
fn a_link_id_used_by_two_users_is_refused_for_both() {
    let dir = std::env::temp_dir().join(format!("su-dupid-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    #[derive(serde::Serialize)]
    struct F {
        shares: Vec<vault::share::ShareRecord>,
    }
    let rec = |owner: &str| vault::share::ShareRecord {
        id: "shl_same".into(),
        secret_sha256: vault::config::sha256_hex(owner.as_bytes()),
        target: format!("{owner}/a.md"),
        kind: "note".into(),
        created_by: owner.into(),
        created_via_token: String::new(),
        created_at: 1,
        expires_at: 0,
        never_expires: true,
        revoked_at: None,
    };
    let ok = vault::share::ShareRecord { id: "shl_other".into(), ..rec("carol") };
    fs::create_dir_all(dir.join("shares")).unwrap();
    fs::write(dir.join("shares").join("alice.toml"), toml::to_string(&F { shares: vec![rec("alice")] }).unwrap()).unwrap();
    fs::write(dir.join("shares").join("bob.toml"), toml::to_string(&F { shares: vec![rec("bob")] }).unwrap()).unwrap();
    fs::write(dir.join("shares").join("carol.toml"), toml::to_string(&F { shares: vec![ok] }).unwrap()).unwrap();
    let all = vault::share::load(&dir).unwrap();
    assert_eq!(all.len(), 1, "both copies of shl_same are dropped, the other link stays");
    assert_eq!(all[0].id, "shl_other");
    fs::remove_dir_all(&dir).unwrap();
}
