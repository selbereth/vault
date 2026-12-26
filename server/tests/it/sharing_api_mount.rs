//! S16: a local recipient reads a share through `@<owner>/<path>` in the operation layer.
//! A local user name wins over a peer alias (D5); such paths never go to a peer.
use crate::common;

use std::fs;

use common::{seed, test_root};
use serde_json::{json, Value};
use vault::api;
use vault::config::{Access, Config, Token};
use vault::error::{Kind, Result};
use vault::store::Store;
use vault::user_shares::UserShares;

fn fixture(name: &str) -> (std::path::PathBuf, Store, Config) {
    let dir = test_root().join(format!("sam-{name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("notes")).unwrap();
    let cfg = r#"
[[users]]
name = "sam"
role = "admin"
grants = [{ folder = "", access = "readwrite" }]

[[users]]
name = "nick"
grants = [{ folder = "nick", access = "readwrite" }]

[[users]]
name = "ann"
grants = [{ folder = "ann", access = "readwrite" }]

[[users]]
name = "gone"
grants = [{ folder = "gone", access = "readwrite" }]
"#;
    fs::write(dir.join("vault.toml"), cfg).unwrap();
    seed(&dir, "nick/x.md", "nick x\n");
    seed(&dir, "nick/plans/a.md", "plan a\n");
    seed(&dir, "nick/plans/deep/d.md", "deep\n");
    seed(&dir, "nick/secret.md", "secret\n");
    seed(&dir, "nick/other/o.md", "other\n");
    seed(&dir, "ann/own.md", "ann\n");
    seed(&dir, "gone/g.md", "gone note\n");
    let store = Store::open(&dir).unwrap();
    let c = Config::load(&dir.join("vault.toml")).unwrap();
    (dir, store, c)
}

fn add(dir: &std::path::Path, owner: &str, path: &str, grantee: &str) -> String {
    let mut t = UserShares::load(dir).unwrap();
    let id = t.add(owner, path, grantee, Access::Read, 10).unwrap();
    t.save(dir).unwrap();
    id
}

fn tok(cfg: &Config, user: &str) -> Token {
    cfg.session_principal(user).unwrap()
}

fn run(store: &Store, t: &Token, op: &str, args: Value) -> Result<Value> {
    api::dispatch(store, t, op, &api::parse_value(args).unwrap())
}

fn entry_names(v: &Value) -> Vec<String> {
    let mut n: Vec<String> =
        v["entries"].as_array().unwrap().iter().map(|e| e["name"].as_str().unwrap().to_string()).collect();
    n.sort();
    n
}

#[test]
fn recipient_reads_shared_file_and_folder_content() {
    let (dir, store, cfg) = fixture("read");
    add(&dir, "nick", "nick/x.md", "ann");
    add(&dir, "nick", "nick/plans", "ann");
    let a = tok(&cfg, "ann");
    let v = run(&store, &a, "read", json!({ "path": "@nick/x.md" })).unwrap();
    assert_eq!(v["content"], "nick x\n");
    let v = run(&store, &a, "read", json!({ "path": "@NICK/plans/deep/d.md" })).unwrap();
    assert_eq!(v["content"], "deep\n");
    let v = run(&store, &a, "list", json!({ "folder": "@nick/plans" })).unwrap();
    assert_eq!(entry_names(&v), vec!["a.md", "deep"]);
}

#[test]
fn unshared_paths_are_plain_not_found() {
    let (dir, store, cfg) = fixture("unshared");
    add(&dir, "nick", "nick/plans/a.md", "ann");
    let a = tok(&cfg, "ann");
    let missing = run(&store, &a, "read", json!({ "path": "@nick/plans/nothing.md" }));
    for p in ["@nick/secret.md", "@nick/other/o.md", "@nick/plans/deep/d.md"] {
        let e = run(&store, &a, "read", json!({ "path": p })).unwrap_err();
        assert_eq!(e.kind, Kind::NotFound, "{p}: {e:?}");
    }
    assert_eq!(missing.unwrap_err().kind, Kind::NotFound);
    let e = run(&store, &a, "list", json!({ "folder": "@nick/other" })).unwrap_err();
    assert_eq!(e.kind, Kind::NotFound, "{e:?}");
    // same message shape for a path that exists and one that does not
    let e1 = run(&store, &a, "read", json!({ "path": "@nick/secret.md" })).unwrap_err();
    let e2 = run(&store, &a, "read", json!({ "path": "@nick/zzz.md" })).unwrap_err();
    assert_eq!(e1.kind, e2.kind);
    assert_eq!(e1.message.replace("secret", "zzz"), e2.message);
}

#[test]
fn owner_root_lists_only_the_shared_chain() {
    let (dir, store, cfg) = fixture("root");
    add(&dir, "nick", "nick/other/o.md", "ann");
    let a = tok(&cfg, "ann");
    for f in ["@nick", "@nick/"] {
        let v = run(&store, &a, "list", json!({ "folder": f })).unwrap();
        assert_eq!(entry_names(&v), vec!["other"], "{f}: {v}");
    }
    let v = run(&store, &a, "list", json!({ "folder": "@nick/other" })).unwrap();
    assert_eq!(entry_names(&v), vec!["o.md"]);
}

#[test]
fn write_type_ops_are_refused() {
    let (dir, store, cfg) = fixture("write");
    add(&dir, "nick", "nick/plans", "ann");
    let a = tok(&cfg, "ann");
    let cases = [
        ("write", json!({ "path": "@nick/plans/new.md", "content": "x" })),
        ("write", json!({ "path": "@nick/plans/a.md", "content": "x" })),
        ("edit", json!({ "path": "@nick/plans/a.md", "old": "plan", "new": "PLAN" })),
        ("delete", json!({ "path": "@nick/plans/a.md" })),
        ("move", json!({ "path": "@nick/plans/a.md", "to": "ann/a.md" })),
        ("move", json!({ "path": "ann/own.md", "to": "@nick/plans/m.md" })),
        ("share_create", json!({ "path": "@nick/plans/a.md" })),
        ("share", json!({ "path": "@nick/plans/a.md", "action": "create" })),
    ];
    for (op, args) in cases {
        let e = run(&store, &a, op, args.clone()).unwrap_err();
        assert!(matches!(e.kind, Kind::Forbidden | Kind::BadRequest), "{op} {args}: {e:?}");
    }
    assert_eq!(fs::read_to_string(dir.join("notes/nick/plans/a.md")).unwrap(), "plan a\n");
    assert!(!dir.join("notes/nick/plans/new.md").exists());
    assert!(!dir.join("notes/ann/a.md").exists());
}

#[test]
fn unknown_peer_alias_falls_through_to_the_peer_layer() {
    let (dir, store, cfg) = fixture("peer");
    add(&dir, "nick", "nick/x.md", "ann");
    let a = tok(&cfg, "ann");
    let before = vault::peer::mounts::forwarded_calls(&dir);
    let e = run(&store, &a, "read", json!({ "path": "@nobody/x.md" })).unwrap_err();
    // Old behavior, unchanged: the peer layer answers (here it refuses before any network call);
    // it is not the local not-found text.
    let old = vault::peer::mounts::handle(
        &store,
        &a,
        "read",
        &api::parse_value(json!({ "path": "@nobody/x.md" })).unwrap(),
        &vault::peer::mounts::resolve("@nobody/x.md").unwrap(),
    )
    .unwrap_err();
    assert_eq!((e.kind, &e.message), (old.kind, &old.message));
    assert_eq!(vault::peer::mounts::forwarded_calls(&dir), before);
}

#[test]
fn revoked_share_is_not_found() {
    let (dir, store, cfg) = fixture("revoked");
    let id = add(&dir, "nick", "nick/plans", "ann");
    let a = tok(&cfg, "ann");
    assert!(run(&store, &a, "read", json!({ "path": "@nick/plans/a.md" })).is_ok());
    let mut t = UserShares::load(&dir).unwrap();
    assert!(t.revoke(&id, "nick", 500));
    t.save(&dir).unwrap();
    let e = run(&store, &a, "read", json!({ "path": "@nick/plans/a.md" })).unwrap_err();
    assert_eq!(e.kind, Kind::NotFound, "{e:?}");
    let e = run(&store, &a, "list", json!({ "folder": "@nick" })).unwrap_err();
    assert_eq!(e.kind, Kind::NotFound, "{e:?}");
}

#[test]
fn disabled_owner_is_not_found() {
    let (dir, store, cfg) = fixture("disabled");
    add(&dir, "gone", "gone/g.md", "ann");
    assert!(run(&store, &tok(&cfg, "ann"), "read", json!({ "path": "@gone/g.md" })).is_ok());
    let text = fs::read_to_string(dir.join("vault.toml"))
        .unwrap()
        .replace("name = \"gone\"\n", "name = \"gone\"\nstatus = \"disabled\"\n");
    fs::write(dir.join("vault.toml"), text).unwrap();
    let cfg2 = Config::load(&dir.join("vault.toml")).unwrap();
    let e = run(&store, &tok(&cfg2, "ann"), "read", json!({ "path": "@gone/g.md" })).unwrap_err();
    assert_eq!(e.kind, Kind::NotFound, "{e:?}");
}

#[test]
fn own_alias_path_is_the_own_home() {
    // Decision: `@self/...` is served like the caller's own `self/...` path (read only here).
    let (_dir, store, cfg) = fixture("self");
    let a = tok(&cfg, "ann");
    let v = run(&store, &a, "read", json!({ "path": "@ann/own.md" })).unwrap();
    assert_eq!(v["content"], "ann\n");
    let e = run(&store, &a, "write", json!({ "path": "@ann/own.md", "content": "x" })).unwrap_err();
    assert_eq!(e.kind, Kind::Forbidden);
}
