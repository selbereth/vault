//! S47: results of find/search/list/backlinks made through `@owner/...` use `@owner/...` paths.
use crate::common;

use std::fs;

use common::{seed, test_root};
use serde_json::{json, Value};
use vault::api;
use vault::config::{Access, Config, Token};
use vault::error::Result;
use vault::store::Store;
use vault::user_shares::UserShares;

fn fixture(name: &str) -> (Store, Config) {
    let dir = test_root().join(format!("s47-{name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("notes")).unwrap();
    let cfg = r#"
[[users]]
name = "quinn"
grants = [{ folder = "quinn", access = "readwrite" }]

[[users]]
name = "ann"
grants = [{ folder = "ann", access = "readwrite" }]
"#;
    fs::write(dir.join("vault.toml"), cfg).unwrap();
    seed(&dir, "quinn/plans/a.md", "plan a quokka links [[b]]\n");
    seed(&dir, "quinn/plans/b.md", "plan b quokka\n");
    seed(&dir, "quinn/secret.md", "secret quokka\n");
    seed(&dir, "ann/own.md", "ann quokka\n");
    let mut t = UserShares::load(&dir).unwrap();
    t.add("quinn", "quinn/plans", "ann", Access::Read, 10).unwrap();
    t.save(&dir).unwrap();
    let store = Store::open(&dir).unwrap();
    (store, Config::load(&dir.join("vault.toml")).unwrap())
}

fn run(store: &Store, t: &Token, op: &str, args: Value) -> Result<Value> {
    api::dispatch(store, t, op, &api::parse_value(args).unwrap())
}

fn paths(v: &Value, key: &str) -> Vec<String> {
    let mut p: Vec<String> = v[key].as_array().unwrap().iter().map(|e| e["path"].as_str().unwrap().to_string()).collect();
    p.sort();
    p
}

#[test]
fn search_and_find_through_at_scope_use_at_paths() {
    let (store, cfg) = fixture("sf");
    let a = cfg.session_principal("ann").unwrap();
    let v = run(&store, &a, "search", json!({"q":"quokka","folder":"@quinn/plans"})).unwrap();
    assert_eq!(paths(&v, "hits"), vec!["@quinn/plans/a.md", "@quinn/plans/b.md"], "{v}");
    let v = run(&store, &a, "find", json!({"folder":"@quinn/plans","type":"note"})).unwrap();
    assert_eq!(paths(&v, "entries"), vec!["@quinn/plans/a.md", "@quinn/plans/b.md"], "{v}");
    assert_eq!(v["folder"], "@quinn/plans", "{v}");
    // the rewritten path can be used again
    let again = run(&store, &a, "read", json!({"path": "@quinn/plans/a.md"})).unwrap();
    assert_eq!(again["path"], "@quinn/plans/a.md");
}

#[test]
fn list_and_backlinks_use_at_paths() {
    let (store, cfg) = fixture("lb");
    let a = cfg.session_principal("ann").unwrap();
    let v = run(&store, &a, "list", json!({"folder":"@quinn/plans"})).unwrap();
    assert_eq!(paths(&v, "entries"), vec!["@quinn/plans/a.md", "@quinn/plans/b.md"], "{v}");
    let v = run(&store, &a, "backlinks", json!({"path":"@quinn/plans/b.md"})).unwrap();
    assert_eq!(v["path"], "@quinn/plans/b.md", "{v}");
    assert_eq!(paths(&v, "backlinks"), vec!["@quinn/plans/a.md"], "{v}");
}

#[test]
fn own_results_are_unchanged() {
    let (store, cfg) = fixture("own");
    let a = cfg.session_principal("ann").unwrap();
    let v = run(&store, &a, "search", json!({"q":"quokka"})).unwrap();
    let p = paths(&v, "hits");
    assert!(p.contains(&"ann/own.md".to_string()), "{p:?}");
    assert!(p.iter().all(|x| !x.starts_with('@')), "{p:?}");
    let v = run(&store, &a, "find", json!({"folder":"ann"})).unwrap();
    assert_eq!(paths(&v, "entries"), vec!["ann/own.md"], "{v}");
    let v = run(&store, &a, "list", json!({"folder":"ann"})).unwrap();
    assert_eq!(paths(&v, "entries"), vec!["ann/own.md"], "{v}");
}
