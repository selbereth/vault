//! S48: a local user name is never a peer alias in the fan-out search or the peer viewer's
//! share operations. Nothing leaves the server for `@<localuser>/...`.
use crate::common;

use std::fs;

use common::{seed, test_root};
use serde_json::json;
use vault::api;
use vault::config::Config;
use vault::error::Kind;
use vault::peer::{fanout, mounts, viewer};
use vault::store::Store;

fn fixture(name: &str) -> (std::path::PathBuf, Store, Config) {
    let dir = test_root().join(format!("rf-{name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("notes")).unwrap();
    let cfg = r#"
[[users]]
name = "morgan"
role = "admin"
grants = [{ folder = "", access = "readwrite" }]

[[users]]
name = "quinn"
grants = [{ folder = "quinn", access = "readwrite" }]
"#;
    fs::write(dir.join("vault.toml"), cfg).unwrap();
    seed(&dir, "quinn/x.md", "needle\n");
    let store = Store::open(&dir).unwrap();
    let c = Config::load(&dir.join("vault.toml")).unwrap();
    (dir, store, c)
}

#[test]
fn search_scoped_to_a_local_user_is_not_forwarded() {
    let (dir, store, cfg) = fixture("search");
    let t = cfg.session_principal("morgan").unwrap();
    let before = mounts::forwarded_calls(&dir);
    for f in ["@quinn/", "@quinn", "@QUINN/plans"] {
        let a = api::parse_value(json!({ "q": "needle", "folder": f })).unwrap();
        let r = fanout::search(&store, &t, &a);
        assert!(matches!(r, Ok(None)), "{f}: {r:?}");
    }
    assert_eq!(mounts::forwarded_calls(&dir), before);
}

#[test]
fn search_scoped_to_a_peer_alias_still_takes_the_peer_path() {
    let (dir, store, cfg) = fixture("peer");
    let t = cfg.session_principal("morgan").unwrap();
    let a = api::parse_value(json!({ "q": "needle", "folder": "@bob/x" })).unwrap();
    let r = fanout::search(&store, &t, &a);
    assert!(!matches!(r, Ok(None)), "{r:?}");
    assert_eq!(mounts::forwarded_calls(&dir), 0);
}

#[test]
fn viewer_share_ops_on_a_local_user_path_are_not_mount_ops() {
    let (dir, store, cfg) = fixture("viewer");
    let t = cfg.session_principal("morgan").unwrap();
    let before = mounts::forwarded_calls(&dir);
    let a = api::parse_value(json!({ "path": "@quinn/x.md" })).unwrap();
    let e = viewer::share_create_on_mount(&store, &t, &a).unwrap_err();
    assert_eq!((e.kind, e.message.as_str()), (Kind::BadRequest, "not a mount path"));
    let a = api::parse_value(json!({ "path": "@QUINN/x.md", "id": "abc" })).unwrap();
    let e = viewer::share_revoke_on_mount(&store, &t, &a).unwrap_err();
    assert_eq!((e.kind, e.message.as_str()), (Kind::BadRequest, "not a mount path"));
    assert_eq!(mounts::forwarded_calls(&dir), before);
    // a peer alias is still a mount path (it fails later, not with "not a mount path")
    let a = api::parse_value(json!({ "path": "@bob/x.md" })).unwrap();
    let e = viewer::share_create_on_mount(&store, &t, &a).unwrap_err();
    assert_ne!(e.message, "not a mount path");
}
