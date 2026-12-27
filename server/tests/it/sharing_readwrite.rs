//! Readwrite local shares: the owner shares a path of their home with another local user as
//! `readwrite`; the recipient changes notes there ONLY, addressed as `@owner/...`.
//! Effective access = min(share access, owner's CURRENT access), recomputed on every use.
use crate::common;

use std::fs;

use common::{seed, test_root};
use serde_json::{json, Value};
use vault::api;
use vault::config::{hash_token, Access, AuditReads, Config, Token};
use vault::error::{Kind, Result};
use vault::store::{Limits, Store};
use vault::user_share_ops as ops;
use vault::user_shares::UserShares;

const NOW: u64 = 2_000_000_000;
const T_FULL: &str = "ann-full-token-readwrite-0000001";
const T_INHERIT: &str = "ann-inherit-token-readwrite-00001";
const T_RO: &str = "ann-readonly-token-readwrite-0001";
const T_NARROW: &str = "ann-narrow-token-readwrite-00001";
const T_QUINN: &str = "quinn-full-token-readwrite-0000001";

const OWNER_RW: &str = "[[users]]\nname = \"quinn\"\ngrants = [{ folder = \"quinn\", access = \"readwrite\" }]\n";
const OWNER_RO: &str = "[[users]]\nname = \"quinn\"\ngrants = [{ folder = \"quinn\", access = \"read\" }]\n";
const OWNER_OFF: &str = "[[users]]\nname = \"quinn\"\nstatus = \"disabled\"\ngrants = [{ folder = \"quinn\", access = \"readwrite\" }]\n";

fn config_text(owner: &str, extra: &str) -> String {
    format!(
        r#"{extra}
[[users]]
name = "morgan"
role = "admin"
grants = [{{ folder = "", access = "readwrite" }}]

{owner}
[[users]]
name = "ann"
grants = [{{ folder = "ann", access = "readwrite" }}]

[[users]]
name = "bob"
grants = [{{ folder = "bob", access = "readwrite" }}]

[[tokens]]
label = "ann-full"
user = "ann"
sha256 = "{full}"
grants = [{{ folder = "ann", access = "readwrite" }}]

[[tokens]]
label = "ann-inherit"
user = "ann"
sha256 = "{inh}"

[[tokens]]
label = "ann-ro"
user = "ann"
sha256 = "{ro}"
grants = [{{ folder = "ann", access = "read" }}]

[[tokens]]
label = "ann-narrow"
user = "ann"
sha256 = "{nar}"
grants = [{{ folder = "ann/sub", access = "readwrite" }}]

[[tokens]]
label = "quinn-full"
user = "quinn"
sha256 = "{quinn}"
grants = [{{ folder = "quinn", access = "readwrite" }}]
"#,
        full = hash_token(T_FULL),
        inh = hash_token(T_INHERIT),
        ro = hash_token(T_RO),
        nar = hash_token(T_NARROW),
        quinn = hash_token(T_QUINN),
    )
}

fn fixture(name: &str, extra: &str) -> (std::path::PathBuf, Store, Config) {
    let dir = test_root().join(format!("rw-{name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("notes")).unwrap();
    fs::write(dir.join("vault.toml"), config_text(OWNER_RW, extra)).unwrap();
    seed(&dir, "quinn/plans/a.md", "plan a\n");
    seed(&dir, "quinn/plans/deep/d.md", "deep\n");
    seed(&dir, "quinn/secret.md", "secret\n");
    seed(&dir, "quinn/single.md", "single\n");
    seed(&dir, "ann/own.md", "ann\n");
    seed(&dir, "bob/b.md", "bob\n");
    let store = Store::open(&dir).unwrap();
    let cfg = Config::load(&dir.join("vault.toml")).unwrap();
    store.set_limits(Limits::from_config(&cfg));
    (dir, store, cfg)
}

fn set_owner(dir: &std::path::Path, owner: &str) {
    fs::write(dir.join("vault.toml"), config_text(owner, "")).unwrap();
}

fn add(dir: &std::path::Path, path: &str, grantee: &str, access: Access) -> String {
    let mut t = UserShares::load(dir).unwrap();
    let id = t.add("quinn", path, grantee, access, 10).unwrap();
    t.save(dir).unwrap();
    id
}

fn session(dir: &std::path::Path, user: &str) -> Token {
    Config::load(&dir.join("vault.toml")).unwrap().session_principal(user).unwrap()
}

fn bearer(dir: &std::path::Path, b: &str) -> Token {
    Config::load(&dir.join("vault.toml")).unwrap().authenticate(b).unwrap()
}

fn run(store: &Store, t: &Token, op: &str, args: Value) -> Result<Value> {
    api::dispatch(store, t, op, &api::parse_value(args).unwrap())
}

fn read_disk(dir: &std::path::Path, rel: &str) -> String {
    fs::read_to_string(dir.join("notes").join(rel)).unwrap_or_else(|_| "<missing>".into())
}

/// Checksum of a note as the caller reads it (replacing an existing note needs it, A5).
fn ck(store: &Store, t: &Token, path: &str) -> String {
    run(store, t, "read", json!({ "path": path })).unwrap()["checksum"].as_str().unwrap().to_string()
}

/// Replace a note the way an agent must: read it first, pass its checksum.
fn put(store: &Store, t: &Token, path: &str, content: &str) -> Result<Value> {
    run(store, t, "write", json!({ "path": path, "content": content, "expected_checksum": ck(store, t, path) }))
}

/// All of these must be refused, and nothing may change on disk.
fn refused(store: &Store, t: &Token, op: &str, args: Value) {
    let r = run(store, t, op, args.clone());
    assert!(r.is_err(), "{op} {args} was allowed: {r:?}");
}

#[test]
fn owner_shares_readwrite_and_it_is_listed() {
    let (dir, store, cfg) = fixture("create", "");
    let quinn = session(&dir, "quinn");
    let r = ops::share_with(&cfg, &store, &dir, &quinn, "quinn/plans", "ann", Access::ReadWrite, None, NOW).unwrap();
    assert_eq!(r["access"], "readwrite");
    let id = r["id"].as_str().unwrap().to_string();
    // the same share again is the same row; a read share of the same path is a different row
    let again = ops::share_with(&cfg, &store, &dir, &quinn, "quinn/plans", "ann", Access::ReadWrite, None, NOW).unwrap();
    assert_eq!(again["id"], id.as_str());
    let l = ops::list_shares(&cfg, &store, &dir, &quinn, NOW).unwrap();
    assert_eq!(l["shares"][0]["access"], "readwrite");
    let ann = session(&dir, "ann");
    let w = ops::shared_with_me(&cfg, &store, &dir, &ann, NOW).unwrap();
    assert_eq!(w["shared"][0]["access"], "readwrite");
    assert_eq!(w["shared"][0]["mount"], "@quinn/plans");
    // public stays read only
    let e = ops::share_with(&cfg, &store, &dir, &quinn, "quinn/plans", "public", Access::ReadWrite, None, NOW).unwrap_err();
    assert_eq!(e.kind, Kind::BadRequest);
}

#[test]
fn owner_needs_readwrite_on_the_path_to_make_a_readwrite_share() {
    let (dir, store, _cfg) = fixture("owner-ro", "");
    set_owner(&dir, OWNER_RO);
    let cfg = Config::load(&dir.join("vault.toml")).unwrap();
    let quinn = session(&dir, "quinn");
    let e = ops::share_with(&cfg, &store, &dir, &quinn, "quinn/plans", "ann", Access::ReadWrite, None, NOW).unwrap_err();
    assert_eq!(e.kind, Kind::Forbidden);
    assert!(UserShares::load(&dir).unwrap().shares.is_empty());
}

#[test]
fn recipient_writes_edits_appends_creates_deletes_moves_inside_the_share() {
    let (dir, store, _cfg) = fixture("inside", "");
    add(&dir, "quinn/plans", "ann", Access::ReadWrite);
    let ann = session(&dir, "ann");
    // write over, result path shown as @quinn/...
    let v = put(&store, &ann, "@quinn/plans/a.md", "new a\n").unwrap();
    assert_eq!(v["path"], "@quinn/plans/a.md");
    assert_eq!(read_disk(&dir, "quinn/plans/a.md"), "new a\n");
    // edit, append
    let c = ck(&store, &ann, "@quinn/plans/a.md");
    run(&store, &ann, "edit", json!({ "path": "@quinn/plans/a.md", "old": "new", "new": "newer", "expected_checksum": c })).unwrap();
    assert_eq!(read_disk(&dir, "quinn/plans/a.md"), "newer a\n");
    run(&store, &ann, "write", json!({ "path": "@quinn/plans/a.md", "content": "more\n", "append": true })).unwrap();
    assert_eq!(read_disk(&dir, "quinn/plans/a.md"), "newer a\nmore\n");
    // create (also in a new subfolder, and with the owner name in another case)
    run(&store, &ann, "write", json!({ "path": "@quinn/plans/b.md", "content": "b\n" })).unwrap();
    run(&store, &ann, "write", json!({ "path": "@QUINN/plans/new/c.md", "content": "c\n" })).unwrap();
    assert_eq!(read_disk(&dir, "quinn/plans/new/c.md"), "c\n");
    // move inside the share
    let m = run(&store, &ann, "move", json!({ "path": "@quinn/plans/b.md", "to": "@quinn/plans/deep/b2.md" })).unwrap();
    assert_eq!(m["to"], "@quinn/plans/deep/b2.md");
    assert_eq!(read_disk(&dir, "quinn/plans/deep/b2.md"), "b\n");
    // delete inside the share (goes to trash)
    run(&store, &ann, "delete", json!({ "path": "@quinn/plans/deep/b2.md" })).unwrap();
    assert!(!dir.join("notes/quinn/plans/deep/b2.md").exists());
    // the owner sees the changes in the own home; the recipient's own home still works
    assert_eq!(read_disk(&dir, "quinn/plans/new/c.md"), "c\n");
    run(&store, &ann, "write", json!({ "path": "ann/mine.md", "content": "m\n" })).unwrap();
    // recipient can read back through the mount
    assert_eq!(run(&store, &ann, "read", json!({ "path": "@quinn/plans/a.md" })).unwrap()["content"], "newer a\nmore\n");
}

#[test]
fn nothing_outside_the_share_can_be_reached() {
    let (dir, store, _cfg) = fixture("outside", "");
    add(&dir, "quinn/plans", "ann", Access::ReadWrite);
    // a symlink inside the share that points out of it
    std::os::unix::fs::symlink("../secret.md", dir.join("notes/quinn/plans/link.md")).unwrap();
    let ann = session(&dir, "ann");
    for p in [
        "@quinn/secret.md",
        "@quinn/plans2/x.md",
        "@quinn/PLANS/x.md",
        "@quinn/plans/../secret.md",
        "@quinn/./plans/../secret.md",
        "@quinn/plans/./../secret.md",
        "@quinn/../ann/x.md",
        "@quinn/../bob/b.md",
        "@quinn",
        "@quinn/plans.md",
        "@quinn/plans/link.md",
        "@bob/b.md",
        "@quinn//secret.md",
        "quinn/plans/a.md",
        "quinn/secret.md",
        "/quinn/plans/a.md",
        "@@quinn/plans/a.md",
    ] {
        refused(&store, &ann, "write", json!({ "path": p, "content": "pwn\n" }));
        refused(&store, &ann, "edit", json!({ "path": p, "old": "secret", "new": "pwn" }));
        refused(&store, &ann, "delete", json!({ "path": p }));
    }
    assert_eq!(read_disk(&dir, "quinn/secret.md"), "secret\n");
    assert_eq!(read_disk(&dir, "quinn/plans/a.md"), "plan a\n");
    assert!(!dir.join("notes/ann/x.md").exists());
    assert_eq!(read_disk(&dir, "bob/b.md"), "bob\n");
    // moves: out of the share, into the share from outside, from the own home, to the own home
    for (from, to) in [
        ("@quinn/plans/a.md", "@quinn/secret2.md"),
        ("@quinn/plans/a.md", "ann/stolen.md"),
        ("@quinn/plans/a.md", "@bob/stolen.md"),
        ("@quinn/plans/a.md", "@quinn/plans/../x.md"),
        ("ann/own.md", "@quinn/plans/in.md"),
        ("@quinn/secret.md", "@quinn/plans/in.md"),
        ("@quinn/plans/link.md", "@quinn/plans/l2.md"),
        ("quinn/plans/a.md", "@quinn/plans/in.md"),
    ] {
        refused(&store, &ann, "move", json!({ "path": from, "to": to }));
    }
    assert_eq!(read_disk(&dir, "quinn/plans/a.md"), "plan a\n");
    assert_eq!(read_disk(&dir, "ann/own.md"), "ann\n");
    assert!(!dir.join("notes/ann/stolen.md").exists());
    assert!(!dir.join("notes/quinn/plans/in.md").exists());
}

#[test]
fn share_root_cannot_be_deleted_or_moved_but_files_in_it_can() {
    let (dir, store, _cfg) = fixture("root", "");
    add(&dir, "quinn/plans", "ann", Access::ReadWrite);
    let ann = session(&dir, "ann");
    refused(&store, &ann, "delete", json!({ "path": "@quinn/plans" }));
    refused(&store, &ann, "move", json!({ "path": "@quinn/plans", "to": "@quinn/plans2" }));
    refused(&store, &ann, "move", json!({ "path": "@quinn/plans/a.md", "to": "@quinn/plans.md" }));
    assert!(dir.join("notes/quinn/plans/a.md").exists());
}

#[test]
fn single_file_share_edit_ok_delete_and_move_refused() {
    let (dir, store, _cfg) = fixture("single", "");
    add(&dir, "quinn/single.md", "ann", Access::ReadWrite);
    let ann = session(&dir, "ann");
    let c = ck(&store, &ann, "@quinn/single.md");
    run(&store, &ann, "edit", json!({ "path": "@quinn/single.md", "old": "single", "new": "edited", "expected_checksum": c })).unwrap();
    run(&store, &ann, "write", json!({ "path": "@quinn/single.md", "content": "again\n", "append": true })).unwrap();
    assert_eq!(read_disk(&dir, "quinn/single.md"), "edited\nagain\n");
    refused(&store, &ann, "delete", json!({ "path": "@quinn/single.md" }));
    refused(&store, &ann, "move", json!({ "path": "@quinn/single.md", "to": "@quinn/other.md" }));
    refused(&store, &ann, "move", json!({ "path": "@quinn/single.md", "to": "ann/x.md" }));
    refused(&store, &ann, "write", json!({ "path": "@quinn/sibling.md", "content": "x" }));
    assert!(dir.join("notes/quinn/single.md").exists());
    assert!(!dir.join("notes/quinn/sibling.md").exists());
}

#[test]
fn read_only_share_still_refuses_every_write() {
    let (dir, store, _cfg) = fixture("ro-share", "");
    add(&dir, "quinn/plans", "ann", Access::Read);
    let ann = session(&dir, "ann");
    assert!(run(&store, &ann, "read", json!({ "path": "@quinn/plans/a.md" })).is_ok());
    refused(&store, &ann, "write", json!({ "path": "@quinn/plans/a.md", "content": "x" }));
    refused(&store, &ann, "write", json!({ "path": "@quinn/plans/new.md", "content": "x" }));
    refused(&store, &ann, "edit", json!({ "path": "@quinn/plans/a.md", "old": "plan", "new": "PLAN" }));
    refused(&store, &ann, "delete", json!({ "path": "@quinn/plans/a.md" }));
    refused(&store, &ann, "move", json!({ "path": "@quinn/plans/a.md", "to": "@quinn/plans/z.md" }));
    assert_eq!(read_disk(&dir, "quinn/plans/a.md"), "plan a\n");
}

#[test]
fn owner_downgrade_lowers_it_at_once() {
    let (dir, store, _cfg) = fixture("downgrade", "");
    add(&dir, "quinn/plans", "ann", Access::ReadWrite);
    let ann = session(&dir, "ann");
    put(&store, &ann, "@quinn/plans/a.md", "one\n").unwrap();
    set_owner(&dir, OWNER_RO);
    refused(&store, &ann, "write", json!({ "path": "@quinn/plans/a.md", "content": "two\n" }));
    refused(&store, &ann, "delete", json!({ "path": "@quinn/plans/a.md" }));
    assert_eq!(read_disk(&dir, "quinn/plans/a.md"), "one\n");
    // still readable, listed as read
    assert!(run(&store, &ann, "read", json!({ "path": "@quinn/plans/a.md" })).is_ok());
    let cfg = Config::load(&dir.join("vault.toml")).unwrap();
    assert_eq!(ops::shared_with_me(&cfg, &store, &dir, &ann, NOW).unwrap()["shared"][0]["access"], "read");
    // upgraded again: works again
    set_owner(&dir, OWNER_RW);
    put(&store, &ann, "@quinn/plans/a.md", "three\n").unwrap();
}

#[test]
fn revoke_and_disabled_owner_end_it() {
    let (dir, store, cfg) = fixture("revoke", "");
    let id = add(&dir, "quinn/plans", "ann", Access::ReadWrite);
    let ann = session(&dir, "ann");
    put(&store, &ann, "@quinn/plans/a.md", "one\n").unwrap();
    // disabled owner
    set_owner(&dir, OWNER_OFF);
    refused(&store, &ann, "write", json!({ "path": "@quinn/plans/a.md", "content": "two\n" }));
    set_owner(&dir, OWNER_RW);
    put(&store, &ann, "@quinn/plans/a.md", "two\n").unwrap();
    // revoked by the owner
    let quinn = session(&dir, "quinn");
    ops::revoke_share(&cfg, &store, &dir, &quinn, &id, 5).unwrap();
    let late = ann.clone();
    refused(&store, &late, "write", json!({ "path": "@quinn/plans/a.md", "content": "three\n" }));
    refused(&store, &late, "delete", json!({ "path": "@quinn/plans/a.md" }));
    assert_eq!(read_disk(&dir, "quinn/plans/a.md"), "two\n");
}

#[test]
fn token_rules_full_inherit_readonly_narrow() {
    let (dir, store, _cfg) = fixture("tokens", "");
    add(&dir, "quinn/plans", "ann", Access::ReadWrite);
    let w = |t: &Token| {
        let c = run(&store, t, "read", json!({ "path": "@quinn/plans/a.md" })).ok().and_then(|v| v["checksum"].as_str().map(String::from));
        run(&store, t, "write", json!({ "path": "@quinn/plans/a.md", "content": "t\n", "expected_checksum": c }))
    };
    assert!(w(&bearer(&dir, T_FULL)).is_ok());
    assert!(w(&bearer(&dir, T_INHERIT)).is_ok());
    assert!(w(&bearer(&dir, T_RO)).is_err(), "read-only token must stay read-only");
    assert!(w(&bearer(&dir, T_NARROW)).is_err(), "narrowed token gets no write through shares");
    // the read-only token cannot even read the share; the narrowed one cannot write
    assert!(run(&store, &bearer(&dir, T_RO), "read", json!({ "path": "@quinn/plans/a.md" })).is_err());
    // a user with no write grant at all stays read only
    assert_eq!(read_disk(&dir, "quinn/plans/a.md"), "t\n");
}

#[test]
fn recipient_cannot_share_link_or_revoke() {
    let (dir, store, cfg) = fixture("noshare", "");
    let id = add(&dir, "quinn/plans", "ann", Access::ReadWrite);
    let ann = session(&dir, "ann");
    for (op, args) in [
        ("share_with", json!({ "path": "@quinn/plans/a.md", "with": "bob" })),
        ("share_with", json!({ "path": "@quinn/plans/a.md", "with": "public" })),
        ("share_with", json!({ "path": "quinn/plans/a.md", "with": "bob", "access": "readwrite" })),
        ("share_create", json!({ "path": "@quinn/plans/a.md" })),
        ("share_create", json!({ "path": "quinn/plans/a.md" })),
        ("share", json!({ "path": "@quinn/plans/a.md" })),
        ("revoke_share", json!({ "id": id.clone() })),
        ("share_revoke", json!({ "id": "shl_x", "path": "@quinn/plans/a.md" })),
    ] {
        refused(&store, &ann, op, args);
    }
    assert!(ops::share_with(&cfg, &store, &dir, &ann, "quinn/plans", "bob", Access::ReadWrite, None, NOW).is_err());
    assert!(ops::share_with(&cfg, &store, &dir, &ann, "@quinn/plans", "bob", Access::Read, None, NOW).is_err());
    assert!(ops::revoke_share(&cfg, &store, &dir, &ann, &id, NOW).is_err());
    assert_eq!(UserShares::load(&dir).unwrap().shares.len(), 1);
    assert!(UserShares::load(&dir).unwrap().shares[0].revoked_at.is_none());
    // and the recipient sees nothing of the owner outside the share
    assert!(run(&store, &ann, "read", json!({ "path": "@quinn/secret.md" })).is_err());
}

#[test]
fn stranger_is_refused() {
    let (dir, store, _cfg) = fixture("stranger", "");
    add(&dir, "quinn/plans", "ann", Access::ReadWrite);
    let bob = session(&dir, "bob");
    refused(&store, &bob, "write", json!({ "path": "@quinn/plans/a.md", "content": "x" }));
    refused(&store, &bob, "edit", json!({ "path": "@quinn/plans/a.md", "old": "plan", "new": "x" }));
    refused(&store, &bob, "delete", json!({ "path": "@quinn/plans/a.md" }));
    refused(&store, &bob, "move", json!({ "path": "@quinn/plans/a.md", "to": "@quinn/plans/z.md" }));
    refused(&store, &bob, "write", json!({ "path": "quinn/plans/a.md", "content": "x" }));
    assert_eq!(read_disk(&dir, "quinn/plans/a.md"), "plan a\n");
}

#[test]
fn bytes_count_against_the_owner_quota() {
    // quinn may hold 1 MiB; ann has no limit at all, so only the owner's quota can refuse.
    let extra = "default_quota_mb = 0\n";
    let (dir, store, _cfg) = fixture("quota", extra);
    let cfg_text = config_text(
        "[[users]]\nname = \"quinn\"\nquota_mb = 1\ngrants = [{ folder = \"quinn\", access = \"readwrite\" }]\n",
        extra,
    );
    fs::write(dir.join("vault.toml"), cfg_text).unwrap();
    let cfg = Config::load(&dir.join("vault.toml")).unwrap();
    store.set_limits(Limits::from_config(&cfg));
    seed(&dir, "quinn/plans/big.md", &"x".repeat(900 * 1024));
    add(&dir, "quinn/plans", "ann", Access::ReadWrite);
    let ann = session(&dir, "ann");
    // a little still fits under the owner's 1 MiB
    run(&store, &ann, "write", json!({ "path": "@quinn/plans/small.md", "content": "y".repeat(50 * 1024) })).unwrap();
    // this one does not: 900 + 50 + 200 KiB > 1 MiB
    let e = run(&store, &ann, "write", json!({ "path": "@quinn/plans/more.md", "content": "z".repeat(200 * 1024) })).unwrap_err();
    assert_eq!(e.kind, Kind::QuotaExceeded, "{e:?}");
    assert!(!dir.join("notes/quinn/plans/more.md").exists());
    let e = run(&store, &ann, "write", json!({ "path": "@quinn/plans/small.md", "content": "w", "append": true }));
    assert!(e.is_ok(), "growth of a few bytes still fits: {e:?}");
    // the recipient's own home is unaffected by the owner's quota
    run(&store, &ann, "write", json!({ "path": "ann/free.md", "content": "q".repeat(300 * 1024) })).unwrap();
    // deleting makes room again
    run(&store, &ann, "delete", json!({ "path": "@quinn/plans/big.md" })).unwrap();
    run(&store, &ann, "write", json!({ "path": "@quinn/plans/more.md", "content": "z".repeat(200 * 1024) })).unwrap();
}

#[test]
fn audit_row_has_the_recipient_as_actor_and_a_redacted_path() {
    let (dir, store, _cfg) = fixture("audit", "");
    add(&dir, "quinn/plans", "ann", Access::ReadWrite);
    let ann = bearer(&dir, T_FULL);
    let check = |op: &str, args: Value| {
        let mut args = args;
        if op == "write" {
            args["expected_checksum"] = json!(ck(&store, &ann, "@quinn/plans/a.md"));
        }
        let a = api::parse_value(args).unwrap();
        let r = api::dispatch(&store, &ann, op, &a);
        assert!(r.is_ok(), "{op}: {r:?}");
        api::audit(&dir, &ann, "token:ann-full", op, &a, &r, "127.0.0.1", AuditReads::Off);
    };
    check("write", json!({ "path": "@quinn/plans/a.md", "content": "audited\n" }));
    check("move", json!({ "path": "@quinn/plans/a.md", "to": "@quinn/plans/deep/renamed-title.md" }));
    check("delete", json!({ "path": "@quinn/plans/deep/renamed-title.md" }));
    vault::audit::flush(&dir);
    let text = fs::read_to_string(dir.join("audit.log")).unwrap();
    for action in ["write", "move", "delete"] {
        let row: Value = text
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .find(|v| v["action"] == action)
            .unwrap_or_else(|| panic!("no {action} row in {text}"));
        assert_eq!(row["actor"], "ann", "{row}");
        assert_eq!(row["result"], "ok");
        let p = row["path"].as_str().unwrap();
        assert!(p.starts_with("quinn/(private)"), "{p}");
    }
    for leak in ["plans", "a.md", "renamed-title", "deep"] {
        assert!(!text.contains(leak), "audit leaks {leak}: {text}");
    }
}

#[test]
fn delete_folder_works_below_a_share_root_only() {
    let (dir, store, _cfg) = fixture("delfolder", "");
    add(&dir, "quinn/plans", "ann", Access::ReadWrite);
    let ann = session(&dir, "ann");
    run(&store, &ann, "write", json!({ "path": "@quinn/plans/sub/x.md", "content": "x" })).unwrap();
    refused(&store, &ann, "delete_folder", json!({ "path": "@quinn/plans", "recursive": true }));
    refused(&store, &ann, "delete_folder", json!({ "path": "@quinn", "recursive": true }));
    // the owner cannot remove the home itself either
    refused(&store, &session(&dir, "quinn"), "delete_folder", json!({ "path": "quinn", "recursive": true }));
    let r = run(&store, &ann, "delete_folder", json!({ "path": "@quinn/plans/sub", "recursive": true })).unwrap();
    assert_eq!(r["path"], "@quinn/plans/sub");
    assert!(!dir.join("notes/quinn/plans/sub").exists());
    assert!(dir.join("notes/quinn/plans/a.md").exists());
}
