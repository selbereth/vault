//! S5: a share target may be a single file of any type (png, pdf, md), under the same path
//! rules as before: no `..`, no symlink out of the tree, no hidden names, private homes intact.
use crate::common;

use std::fs;

use common::test_root;
use vault::config::{Access, Grant, Private, Token};
use vault::store::Store;

fn tok(user: &str, folder: &str) -> Token {
    Token {
        label: format!("{user}-t"),
        user: user.into(),
        sha256: String::new(),
        grants: vec![Grant { folder: folder.into(), access: Access::ReadWrite }],
        private: Private {
            homes: vec!["alice".into(), "bob".into()],
            allow: vec![user.to_ascii_lowercase()],
            rw: Vec::new(),
        },
    }
}

fn fixture(name: &str) -> (std::path::PathBuf, Store) {
    let dir = test_root().join(format!("ssf-{name}"));
    let _ = fs::remove_dir_all(&dir);
    let notes = dir.join("notes");
    fs::create_dir_all(notes.join("alice/pics")).unwrap();
    fs::create_dir_all(notes.join("bob")).unwrap();
    fs::write(notes.join("alice/pics/a.png"), b"\x89PNG\r\n\x1a\nxx").unwrap();
    fs::write(notes.join("alice/n.md"), "# n").unwrap();
    fs::write(notes.join("alice/.hidden.png"), b"x").unwrap();
    fs::write(notes.join("bob/b.png"), b"\x89PNG").unwrap();
    let store = Store::open(&dir).unwrap();
    (dir, store)
}

#[test]
fn png_and_md_single_targets_resolve() {
    let (_d, s) = fixture("ok");
    let t = tok("alice", "alice");
    let (p, _) = s.share_target(&t, "alice/pics/a.png").unwrap();
    assert_eq!(p, "alice/pics/a.png");
    let (p, k) = s.share_target(&t, "alice/n.md").unwrap();
    assert_eq!((p.as_str(), k), ("alice/n.md", "note"));
    // folders still work
    assert_eq!(s.share_target(&t, "alice/pics").unwrap().1, "folder");
}

#[test]
fn directory_traversal_refused() {
    let (_d, s) = fixture("trav");
    let t = tok("alice", "alice");
    assert!(s.share_target(&t, "alice/../bob/b.png").is_err());
    assert!(s.share_target(&t, "../etc/passwd.png").is_err());
    assert!(s.share_target(&t, "/etc/a.png").is_err());
    assert!(s.share_target(&t, "alice/.hidden.png").is_err());
}

#[test]
fn symlink_escape_refused() {
    let (d, s) = fixture("sym");
    let outside = d.join("outside.png");
    fs::write(&outside, b"secret").unwrap();
    std::os::unix::fs::symlink(&outside, d.join("notes/alice/link.png")).unwrap();
    let t = tok("alice", "alice");
    assert!(s.share_target(&t, "alice/link.png").is_err());
    // symlink into another user's home is refused too
    std::os::unix::fs::symlink(d.join("notes/bob/b.png"), d.join("notes/alice/bl.png")).unwrap();
    assert!(s.share_target(&t, "alice/bl.png").is_err());
}

#[test]
fn other_users_home_refused() {
    let (_d, s) = fixture("home");
    // alice holds a root grant but may not enter bob's home
    let t = tok("alice", "");
    assert!(s.share_target(&t, "bob/b.png").is_err());
    assert!(s.share_target(&t, "alice/pics/a.png").is_ok());
}

#[test]
fn missing_file_refused() {
    let (_d, s) = fixture("miss");
    let t = tok("alice", "alice");
    assert!(s.share_target(&t, "alice/pics/nope.png").is_err());
    assert!(s.share_target(&t, "alice/nope.md").is_err());
}
