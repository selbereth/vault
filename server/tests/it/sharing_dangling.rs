//! S24: a share row outlives the owner's file or folder. The row stays in the table but must
//! resolve to not-found for the recipient, and never to another owner's data. Only the owner can
//! create files in their own home, so a NEW file the owner later creates at the old path IS covered
//! by the old row: accepted and documented here (the row is by path, the table stores no kind or id).
use crate::common;

use std::fs;
use std::os::unix::fs::symlink;

use common::{seed, test_root};
use vault::config::{hash_token, Access, Config, Token};
use vault::store::Store;
use vault::user_shares;

const ANN_ROOT: &str = "ann-root-token-sharing-dangl-0001";
const NOW: u64 = 1_000;

fn fixture(name: &str) -> (std::path::PathBuf, Store, Config) {
    let dir = test_root().join(format!("sd-{name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("notes")).unwrap();
    let cfg = format!(
        r#"
[[users]]
name = "sam"
role = "admin"
grants = [{{ folder = "", access = "readwrite" }}]

[[users]]
name = "nick"
grants = [{{ folder = "nick", access = "readwrite" }}]

[[users]]
name = "ann"
grants = [{{ folder = "ann", access = "readwrite" }}]

[[tokens]]
label = "ann-root"
user = "ann"
sha256 = "{r}"
grants = [{{ folder = "", access = "readwrite" }}]
"#,
        r = hash_token(ANN_ROOT),
    );
    fs::write(dir.join("vault.toml"), cfg).unwrap();
    seed(&dir, "nick/plans/a.md", "plan a\n");
    seed(&dir, "nick/plans/deep/d.md", "deep\n");
    seed(&dir, "nick/other/o.md", "other\n");
    seed(&dir, "nick/secret.md", "secret\n");
    seed(&dir, "ann/own.md", "ann\n");
    seed(&dir, "sam/s.md", "sam private\n");
    seed(&dir, "sam/sub/t.md", "sam sub\n");
    let store = Store::open(&dir).unwrap();
    let c = Config::load(&dir.join("vault.toml")).unwrap();
    (dir, store, c)
}

/// Share through the real create path, as nick.
fn share(cfg: &Config, store: &Store, path: &str) {
    let nick = cfg.session_principal("nick").unwrap();
    user_shares::create(cfg, store, &nick, path, "ann", Access::Read, 10).expect("create share");
}

fn ann(cfg: &Config, store: &Store) -> Token {
    store.with_shares(cfg, &cfg.session_principal("ann").unwrap(), NOW).unwrap()
}

fn notes(dir: &std::path::Path, rel: &str) -> std::path::PathBuf {
    dir.join("notes").join(rel)
}

#[test]
fn c1_deleted_file_is_not_found() {
    let (dir, store, cfg) = fixture("c1");
    share(&cfg, &store, "nick/plans/a.md");
    assert!(store.read(&ann(&cfg, &store), "nick/plans/a.md").is_ok());
    fs::remove_file(notes(&dir, "nick/plans/a.md")).unwrap();
    let a = ann(&cfg, &store);
    assert_eq!(store.read(&a, "nick/plans/a.md").unwrap_err().status(), 404);
    assert!(store.read(&a, "nick/secret.md").is_err());
    assert!(store.read(&a, "sam/s.md").is_err());
}

#[test]
fn c2_deleted_folder_listing_is_not_found() {
    let (dir, store, cfg) = fixture("c2");
    share(&cfg, &store, "nick/plans");
    assert!(store.list(&ann(&cfg, &store), "nick/plans").is_ok());
    fs::remove_dir_all(notes(&dir, "nick/plans")).unwrap();
    let a = ann(&cfg, &store);
    assert_eq!(store.list(&a, "nick/plans").unwrap_err().status(), 404);
    assert_eq!(store.read(&a, "nick/plans/a.md").unwrap_err().status(), 404);
    assert!(store.list(&a, "nick/other").is_err());
}

#[test]
fn c3_renamed_file_and_folder_old_path_gone_new_path_hidden() {
    let (dir, store, cfg) = fixture("c3");
    share(&cfg, &store, "nick/plans/a.md");
    share(&cfg, &store, "nick/other");
    fs::rename(notes(&dir, "nick/plans/a.md"), notes(&dir, "nick/plans/b.md")).unwrap();
    fs::rename(notes(&dir, "nick/other"), notes(&dir, "nick/moved")).unwrap();
    let a = ann(&cfg, &store);
    assert_eq!(store.read(&a, "nick/plans/a.md").unwrap_err().status(), 404);
    assert!(store.read(&a, "nick/plans/b.md").is_err(), "renamed file must not become visible");
    assert_eq!(store.list(&a, "nick/other").unwrap_err().status(), 404);
    assert!(store.list(&a, "nick/moved").is_err());
    assert!(store.read(&a, "nick/moved/o.md").is_err());
}

#[test]
fn c4_type_change_stays_by_path_only() {
    // The table stores no kind. A path replaced by the other kind stays covered by path (same
    // owner, same path): documented. Nothing outside the shared path becomes visible.
    let (dir, store, cfg) = fixture("c4");
    share(&cfg, &store, "nick/other");
    share(&cfg, &store, "nick/plans/a.md");
    // folder -> file
    fs::remove_dir_all(notes(&dir, "nick/other")).unwrap();
    fs::write(notes(&dir, "nick/other"), "now a file\n").unwrap();
    // file -> folder
    fs::remove_file(notes(&dir, "nick/plans/a.md")).unwrap();
    fs::create_dir(notes(&dir, "nick/plans/a.md")).unwrap();
    fs::write(notes(&dir, "nick/plans/a.md/inner.md"), "inner\n").unwrap();
    let a = ann(&cfg, &store);
    // whatever happens must be a clean result, and siblings stay hidden
    let _ = store.read(&a, "nick/other");
    let _ = store.list(&a, "nick/plans/a.md");
    assert!(store.read(&a, "nick/plans/deep/d.md").is_err());
    assert!(store.read(&a, "nick/secret.md").is_err());
    assert!(store.list(&a, "nick/plans").map(|l| l.entries.iter().all(|e| e.name == "a.md")).unwrap_or(true));
}

#[test]
fn c5_symlinks_are_not_followed_through_a_share() {
    let (dir, store, cfg) = fixture("c5");
    share(&cfg, &store, "nick/plans");
    // links inside the shared folder: to another user's file and folder, and outside the notes root
    symlink("../../sam/s.md", notes(&dir, "nick/plans/link.md")).unwrap();
    symlink("../../sam/sub", notes(&dir, "nick/plans/lnkdir")).unwrap();
    symlink("../secret.md", notes(&dir, "nick/plans/up.md")).unwrap();
    symlink("/etc/passwd", notes(&dir, "nick/plans/abs.md")).unwrap();
    let a = ann(&cfg, &store);
    for p in ["nick/plans/link.md", "nick/plans/up.md", "nick/plans/abs.md", "nick/plans/lnkdir/t.md"] {
        assert!(store.read(&a, p).is_err(), "{p} must not be readable through the share");
    }
    assert!(store.list(&a, "nick/plans/lnkdir").is_err());
    // listing the shared folder does not expose link targets' content
    let l = store.list(&a, "nick/plans").unwrap();
    assert!(!l.entries.iter().any(|e| e.name == "lnkdir" || e.name == "link.md" || e.name == "up.md"));
}

#[test]
fn c5b_shared_path_itself_a_symlink_out_of_the_home() {
    let (dir, store, cfg) = fixture("c5b");
    symlink("../sam", notes(&dir, "nick/ln")).unwrap();
    symlink("../sam/s.md", notes(&dir, "nick/lf.md")).unwrap();
    // create may refuse (fine); if it succeeds the share must not reach sam
    let nick = cfg.session_principal("nick").unwrap();
    let _ = user_shares::create(&cfg, &store, &nick, "nick/ln", "ann", Access::Read, 10);
    let _ = user_shares::create(&cfg, &store, &nick, "nick/lf.md", "ann", Access::Read, 10);
    let a = ann(&cfg, &store);
    for p in ["nick/ln/s.md", "nick/lf.md", "sam/s.md", "sam/sub/t.md"] {
        assert!(store.read(&a, p).is_err(), "{p}");
    }
    assert!(store.list(&a, "nick/ln").is_err());
    assert!(store.list(&a, "sam").is_err());
}

#[test]
fn c6_path_normalization_cannot_escape() {
    let (_dir, store, cfg) = fixture("c6");
    share(&cfg, &store, "nick/plans/a.md");
    share(&cfg, &store, "nick/other/");
    let a = ann(&cfg, &store);
    assert!(store.read(&a, "nick/plans/a.md").is_ok());
    // double slashes normalize to the same shared path, never to another one
    if let Ok(r) = store.read(&a, "nick//plans//a.md") {
        assert_eq!(r.content, "plan a\n");
    }
    assert!(store.list(&a, "nick/other/").is_ok());
    for p in [
        "nick/plans/../secret.md",
        "nick/other/../secret.md",
        "nick/other/../../sam/s.md",
        "nick/plans/./deep/d.md",
        "NICK/secret.md",
        "NICK/Plans/deep/d.md",
        "nick/plans/a.md/../deep/d.md",
        "/nick/secret.md",
        "nick\\secret.md",
    ] {
        if let Ok(r) = store.read(&a, p) {
            panic!("{p} must not be readable, got {:?}", r.content);
        }
    }
    assert!(store.list(&a, "nick/other/..").is_err());
    assert!(store.list(&a, "NICK").map(|l| l.entries.iter().all(|e| e.name == "other" || e.name == "plans")).unwrap_or(true));
}
