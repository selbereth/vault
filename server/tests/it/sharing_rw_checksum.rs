//! Nobody (recipients of a readwrite local share included) can overwrite an existing note blindly: replacing
//! (write without append, or edit) needs `expected_checksum` from reading it first. Creating and
//! appending need none (assumption A5: every principal, owner included).
use crate::common;

use std::fs;

use common::{seed, test_root};
use serde_json::{json, Value};
use vault::api;
use vault::config::{Access, Config, Token};
use vault::error::{Kind, Result};
use vault::store::{Limits, Store};
use vault::user_shares::UserShares;

const CFG: &str = r#"
[[users]]
name = "morgan"
role = "admin"
grants = [{ folder = "", access = "readwrite" }]

[[users]]
name = "quinn"
grants = [{ folder = "quinn", access = "readwrite" }]

[[users]]
name = "ann"
grants = [{ folder = "ann", access = "readwrite" }]
"#;

fn fixture(name: &str, share: &str) -> (std::path::PathBuf, Store, Token, Token) {
    let dir = test_root().join(format!("rwck-{name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("notes")).unwrap();
    fs::write(dir.join("vault.toml"), CFG).unwrap();
    seed(&dir, "quinn/plans/a.md", "plan a\n");
    seed(&dir, "quinn/single.md", "single\n");
    seed(&dir, "ann/own.md", "ann\n");
    let store = Store::open(&dir).unwrap();
    let cfg = Config::load(&dir.join("vault.toml")).unwrap();
    store.set_limits(Limits::from_config(&cfg));
    let mut t = UserShares::load(&dir).unwrap();
    t.add("quinn", share, "ann", Access::ReadWrite, 10).unwrap();
    t.save(&dir).unwrap();
    let ann = cfg.session_principal("ann").unwrap();
    let quinn = cfg.session_principal("quinn").unwrap();
    (dir, store, ann, quinn)
}

fn run(store: &Store, t: &Token, op: &str, args: Value) -> Result<Value> {
    api::dispatch(store, t, op, &api::parse_value(args).unwrap())
}

fn disk(dir: &std::path::Path, rel: &str) -> String {
    fs::read_to_string(dir.join("notes").join(rel)).unwrap_or_else(|_| "<missing>".into())
}

fn checksum(store: &Store, t: &Token, path: &str) -> String {
    run(store, t, "read", json!({ "path": path })).unwrap()["checksum"].as_str().unwrap().to_string()
}

#[test]
fn overwrite_without_checksum_is_refused() {
    let (dir, store, ann, _) = fixture("nock", "quinn/plans");
    let e = run(&store, &ann, "write", json!({ "path": "@quinn/plans/a.md", "content": "gone\n" })).unwrap_err();
    assert_eq!(e.kind, Kind::Conflict, "{e:?}");
    let m = e.to_string();
    assert!(m.contains("read the note first") && m.contains("expected_checksum"), "{m}");
    assert!(!m.contains("plan a"), "must not echo content: {m}");
    assert_eq!(disk(&dir, "quinn/plans/a.md"), "plan a\n");
    let e = run(&store, &ann, "edit", json!({ "path": "@quinn/plans/a.md", "old": "plan", "new": "PLAN" })).unwrap_err();
    assert_eq!(e.kind, Kind::Conflict, "{e:?}");
    assert_eq!(disk(&dir, "quinn/plans/a.md"), "plan a\n");
}

#[test]
fn wrong_checksum_is_refused_without_revealing_the_right_one() {
    let (dir, store, ann, _) = fixture("wrong", "quinn/plans");
    let good = checksum(&store, &ann, "@quinn/plans/a.md");
    let bad = "0".repeat(64);
    let e = run(&store, &ann, "write", json!({ "path": "@quinn/plans/a.md", "content": "x\n", "expected_checksum": bad })).unwrap_err();
    assert_eq!(e.kind, Kind::Conflict);
    assert!(!e.to_string().contains(&good), "{e}");
    let e = run(&store, &ann, "edit", json!({ "path": "@quinn/plans/a.md", "old": "plan", "new": "P", "expected_checksum": bad })).unwrap_err();
    assert!(!e.to_string().contains(&good), "{e}");
    assert_eq!(disk(&dir, "quinn/plans/a.md"), "plan a\n");
}

#[test]
fn right_checksum_overwrites_and_edits() {
    let (dir, store, ann, _) = fixture("right", "quinn/plans");
    let c = checksum(&store, &ann, "@quinn/plans/a.md");
    let w = run(&store, &ann, "write", json!({ "path": "@quinn/plans/a.md", "content": "new\n", "expected_checksum": c })).unwrap();
    assert_eq!(disk(&dir, "quinn/plans/a.md"), "new\n");
    let c2 = w["checksum"].as_str().unwrap();
    run(&store, &ann, "edit", json!({ "path": "@quinn/plans/a.md", "old": "new", "new": "newer", "expected_checksum": c2 })).unwrap();
    assert_eq!(disk(&dir, "quinn/plans/a.md"), "newer\n");
}

#[test]
fn new_file_needs_no_checksum_but_cannot_clobber() {
    let (dir, store, ann, _) = fixture("new", "quinn/plans");
    run(&store, &ann, "write", json!({ "path": "@quinn/plans/b.md", "content": "b\n" })).unwrap();
    assert_eq!(disk(&dir, "quinn/plans/b.md"), "b\n");
    // same call again: the file exists now, so it is refused
    let e = run(&store, &ann, "write", json!({ "path": "@quinn/plans/b.md", "content": "again\n" })).unwrap_err();
    assert_eq!(e.kind, Kind::Conflict);
    assert_eq!(disk(&dir, "quinn/plans/b.md"), "b\n");
}

#[test]
fn append_needs_no_checksum() {
    let (dir, store, ann, _) = fixture("append", "quinn/plans");
    run(&store, &ann, "write", json!({ "path": "@quinn/plans/a.md", "content": "more\n", "append": true })).unwrap();
    assert_eq!(disk(&dir, "quinn/plans/a.md"), "plan a\nmore\n");
}

#[test]
fn file_changed_after_read_refuses_the_old_checksum() {
    let (dir, store, ann, quinn) = fixture("race", "quinn/plans");
    let old = checksum(&store, &ann, "@quinn/plans/a.md");
    let oc = checksum(&store, &quinn, "quinn/plans/a.md");
    run(&store, &quinn, "write", json!({ "path": "quinn/plans/a.md", "content": "owner changed\n", "expected_checksum": oc })).unwrap();
    let e = run(&store, &ann, "write", json!({ "path": "@quinn/plans/a.md", "content": "stale\n", "expected_checksum": old })).unwrap_err();
    assert_eq!(e.kind, Kind::Conflict);
    assert_eq!(disk(&dir, "quinn/plans/a.md"), "owner changed\n");
}

#[test]
fn owner_and_own_home_need_the_checksum_too() {
    // A5 (2026-12-17): every principal, not only recipients.
    let (dir, store, ann, quinn) = fixture("owner", "quinn/plans");
    let e = run(&store, &quinn, "write", json!({ "path": "quinn/plans/a.md", "content": "x\n" })).unwrap_err();
    assert_eq!(e.kind, Kind::Conflict);
    let e = run(&store, &ann, "write", json!({ "path": "ann/own.md", "content": "x\n" })).unwrap_err();
    assert_eq!(e.kind, Kind::Conflict);
    assert_eq!(disk(&dir, "quinn/plans/a.md"), "plan a\n");
    let c = checksum(&store, &quinn, "quinn/plans/a.md");
    run(&store, &quinn, "write", json!({ "path": "quinn/plans/a.md", "content": "owner overwrite\n", "expected_checksum": c })).unwrap();
    let c = checksum(&store, &quinn, "quinn/plans/a.md");
    run(&store, &quinn, "edit", json!({ "path": "quinn/plans/a.md", "old": "owner", "new": "OWNER", "expected_checksum": c })).unwrap();
    // new notes and append stay free
    run(&store, &ann, "write", json!({ "path": "ann/new.md", "content": "n\n" })).unwrap();
    run(&store, &ann, "write", json!({ "path": "ann/own.md", "content": "more\n", "append": true })).unwrap();
}

#[test]
fn single_file_share_edit_follows_the_same_rule() {
    let (dir, store, ann, _) = fixture("single", "quinn/single.md");
    let e = run(&store, &ann, "edit", json!({ "path": "@quinn/single.md", "old": "single", "new": "edited" })).unwrap_err();
    assert_eq!(e.kind, Kind::Conflict);
    let c = checksum(&store, &ann, "@quinn/single.md");
    run(&store, &ann, "edit", json!({ "path": "@quinn/single.md", "old": "single", "new": "edited", "expected_checksum": c })).unwrap();
    assert_eq!(disk(&dir, "quinn/single.md"), "edited\n");
    let e = run(&store, &ann, "write", json!({ "path": "@quinn/single.md", "content": "x\n" })).unwrap_err();
    assert_eq!(e.kind, Kind::Conflict);
}

#[test]
fn quota_error_for_a_recipient_hides_the_owners_numbers() {
    let (dir, store, ann, _) = fixture("quota", "quinn/plans");
    let cfg_text = format!("{CFG}\n").replace(
        "name = \"quinn\"\n",
        "name = \"quinn\"\nquota_mb = 1\n",
    );
    fs::write(dir.join("vault.toml"), cfg_text).unwrap();
    let cfg = Config::load(&dir.join("vault.toml")).unwrap();
    store.set_limits(Limits::from_config(&cfg));
    seed(&dir, "quinn/plans/big.md", &"x".repeat(1000 * 1024));
    let e = run(&store, &ann, "write", json!({ "path": "@quinn/plans/more.md", "content": "z".repeat(100 * 1024) })).unwrap_err();
    assert_eq!(e.kind, Kind::QuotaExceeded);
    let m = e.to_string();
    assert!(m.contains("owner's storage is full"), "{m}");
    assert!(!m.contains("KiB") && !m.contains("quinn") && !m.chars().any(|c| c.is_ascii_digit()), "{m}");
}

#[test]
fn usage_entries_of_both_sides_are_refreshed_after_a_write() {
    // quota 1 MiB for quinn; the owner fills his home, a recipient delete frees room, and both
    // the owner and the recipient path must see the new usage at once (no stale cache).
    let (dir, store, ann, quinn) = fixture("usage", "quinn/plans");
    let cfg_text = CFG.replace("name = \"quinn\"\n", "name = \"quinn\"\nquota_mb = 1\n");
    fs::write(dir.join("vault.toml"), cfg_text).unwrap();
    let cfg = Config::load(&dir.join("vault.toml")).unwrap();
    store.set_limits(Limits::from_config(&cfg));
    let quinn = cfg.session_principal("quinn").unwrap_or(quinn);
    let ann = cfg.session_principal("ann").unwrap_or(ann);
    seed(&dir, "quinn/plans/big.md", &"x".repeat(900 * 1024));
    // prime both caches
    run(&store, &quinn, "write", json!({ "path": "quinn/n1.md", "content": "1" })).unwrap();
    run(&store, &ann, "write", json!({ "path": "@quinn/plans/s1.md", "content": "1" })).unwrap();
    // recipient deletes the big note: owner may write a large note straight away
    run(&store, &ann, "delete", json!({ "path": "@quinn/plans/big.md" })).unwrap();
    run(&store, &quinn, "write", json!({ "path": "quinn/n2.md", "content": "y".repeat(500 * 1024) })).unwrap();
    // owner's big write is now visible to the recipient: a further big recipient write is refused
    let e = run(&store, &ann, "write", json!({ "path": "@quinn/plans/s2.md", "content": "z".repeat(700 * 1024) })).unwrap_err();
    assert_eq!(e.kind, Kind::QuotaExceeded);
}
