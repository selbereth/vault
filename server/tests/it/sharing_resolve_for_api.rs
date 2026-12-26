//! S48 part 2: no api.rs path forwards `@<localuser>/...` to a peer (safety net behind the S16
//! local branch); a normal peer alias still goes to the peer layer.
use crate::common;

use std::fs;

use common::{seed, test_root};
use serde_json::{json, Value};
use vault::api;
use vault::config::Config;
use vault::peer::mounts;
use vault::store::Store;

fn fixture(name: &str) -> (std::path::PathBuf, Store, Config) {
    let dir = test_root().join(format!("rfa-{name}"));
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

fn calls(path_key: &str, p: &str) -> Vec<(&'static str, Value)> {
    vec![
        ("read", json!({ path_key: p })),
        ("list", json!({ "folder": p })),
        ("find", json!({ "folder": p, "q": "x" })),
        ("search", json!({ "q": "needle", "folder": p })),
        ("backlinks", json!({ "path": p })),
        ("write", json!({ "path": p, "content": "w" })),
        ("edit", json!({ "path": p, "old": "a", "new": "b" })),
        ("move", json!({ "path": p, "to": "morgan/y.md" })),
        ("move", json!({ "path": "morgan/y.md", "to": p })),
        ("delete", json!({ "path": p })),
        ("share_create", json!({ "path": p })),
        ("share", json!({ "path": p })),
        ("share_revoke", json!({ "path": p, "id": "abc" })),
    ]
}

#[test]
fn no_api_op_forwards_a_local_user_path() {
    let (dir, store, cfg) = fixture("local");
    let t = cfg.session_principal("morgan").unwrap();
    let before = mounts::forwarded_calls(&dir);
    for p in ["@quinn/x.md", "@QUINN/x.md", "@quinn/", "@QUINN/sub/z.md"] {
        for (op, args) in calls("path", p) {
            let _ = api::dispatch(&store, &t, op, &api::parse_value(args).unwrap());
            assert_eq!(mounts::forwarded_calls(&dir), before, "{op} {p}");
        }
    }
}

#[test]
fn a_peer_alias_still_reaches_the_peer_layer() {
    let (_dir, store, cfg) = fixture("peer");
    let t = cfg.session_principal("morgan").unwrap();
    // the local-owner branch would answer "needle"; a peer alias must not be served locally
    let r = api::dispatch(&store, &t, "read", &api::parse_value(json!({ "path": "@bob/x.md" })).unwrap());
    assert!(r.is_err(), "{r:?}");
    let e = api::dispatch(&store, &t, "share_create", &api::parse_value(json!({ "path": "@bob/x.md" })).unwrap())
        .unwrap_err();
    assert_ne!(e.message, "not a mount path");
}
