//! Wiki-link fallback tiers: permalink, folder-note, path suffix. Only used when exact tiers miss.
use crate::common;

use std::fs;

use common::{open, seed, setup, test_root, token};
use vault::config::{hash_token, Access, Config, Token};
use vault::store::Store;
use vault::user_shares::UserShares;

fn status(store: &Store, t: &Token, from: &str, i: usize) -> (String, Option<String>, Vec<String>) {
    let l = &store.read(t, from).unwrap().links[i];
    (l.status.to_string(), l.path.clone(), l.candidates.clone())
}

#[test]
fn suffix_resolves_folder_note() {
    let dir = setup("lf_suffix");
    seed(&dir, "projects/a.md", "[[projects/x]] [[Projects/X.md]]");
    seed(&dir, "projects/x/x.md", "x");
    let (store, cfg) = open(&dir);
    let t = token(&cfg, "alice-rw");
    for i in 0..2 {
        let (s, p, _) = status(&store, t, "projects/a.md", i);
        assert_eq!((s.as_str(), p.as_deref()), ("resolved", Some("projects/x/x.md")));
    }
}

#[test]
fn permalink_with_memory_prefix() {
    let dir = setup("lf_permalink");
    seed(&dir, "projects/a.md", "[[memory/projects/x/x]] [[projects/x/x]]");
    seed(&dir, "projects/other/note.md", "---\npermalink: projects/x/x\n---\nbody");
    let (store, cfg) = open(&dir);
    let t = token(&cfg, "alice-rw");
    for i in 0..2 {
        let (s, p, _) = status(&store, t, "projects/a.md", i);
        assert_eq!((s.as_str(), p.as_deref()), ("resolved", Some("projects/other/note.md")), "{i}");
    }
}

#[test]
fn same_suffix_is_ambiguous() {
    let dir = setup("lf_ambig");
    seed(&dir, "projects/a.md", "[[sub/x]]");
    seed(&dir, "projects/one/sub/x.md", "1");
    seed(&dir, "projects/two/sub/x.md", "2");
    let (store, cfg) = open(&dir);
    let t = token(&cfg, "alice-rw");
    let (s, p, c) = status(&store, t, "projects/a.md", 0);
    assert_eq!(s, "ambiguous");
    assert!(p.is_none());
    assert_eq!(c, vec!["projects/one/sub/x.md", "projects/two/sub/x.md"]);
}

#[test]
fn exact_tier_wins_over_fallback() {
    let dir = setup("lf_exact");
    seed(&dir, "projects/a.md", "[[projects/x]]");
    seed(&dir, "projects/x.md", "exact");
    seed(&dir, "projects/deep/projects/x/x.md", "folder note");
    let (store, cfg) = open(&dir);
    let (s, p, _) = status(&store, token(&cfg, "alice-rw"), "projects/a.md", 0);
    assert_eq!((s.as_str(), p.as_deref()), ("resolved", Some("projects/x.md")));
}

#[test]
fn suffix_only_at_segment_boundary() {
    let dir = setup("lf_boundary");
    seed(&dir, "projects/a.md", "[[ojects/x]]");
    seed(&dir, "projects/projects/x.md", "x");
    let (store, cfg) = open(&dir);
    let (s, _, _) = status(&store, token(&cfg, "alice-rw"), "projects/a.md", 0);
    assert_eq!(s, "unresolved");
}

#[test]
fn backlinks_include_folder_note_case() {
    let dir = setup("lf_back");
    seed(&dir, "projects/a.md", "[[projects/x]]");
    seed(&dir, "projects/x/x.md", "x");
    let (store, cfg) = open(&dir);
    let b = store.backlinks(token(&cfg, "alice-rw"), "projects/x/x.md").unwrap();
    assert_eq!(b.backlinks.len(), 1);
    assert_eq!(b.backlinks[0].path, "projects/a.md");
}

fn two_homes(name: &str) -> (std::path::PathBuf, Store, Config) {
    let dir = test_root().join(format!("lf-{name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("notes")).unwrap();
    let cfg = format!(
        r#"
[[users]]
name = "quinn"
grants = [{{ folder = "quinn", access = "readwrite" }}]

[[users]]
name = "ann"
grants = [{{ folder = "ann", access = "readwrite" }}]

[[tokens]]
label = "ann-t"
user = "ann"
sha256 = "{s}"
grants = [{{ folder = "ann", access = "readwrite" }}]
"#,
        s = hash_token("ann-token-link-fallbacks-0001"),
    );
    fs::write(dir.join("vault.toml"), cfg).unwrap();
    seed(&dir, "ann/a.md", "[[projects/van-ness-sale]] [[memory/secret/s]] [[plans/b]]");
    seed(&dir, "quinn/projects/van-ness-sale/van-ness-sale.md", "private");
    seed(&dir, "quinn/secret/s.md", "---\npermalink: secret/s\n---\nprivate");
    seed(&dir, "quinn/plans/a.md", "shared");
    seed(&dir, "quinn/plans/b.md", "unshared sibling");
    let store = Store::open(&dir).unwrap();
    let c = Config::load(&dir.join("vault.toml")).unwrap();
    (dir, store, c)
}

#[test]
fn unreadable_home_stays_unresolved() {
    let (_d, store, cfg) = two_homes("home");
    let t = token(&cfg, "ann-t");
    for i in 0..3 {
        let (s, p, c) = status(&store, t, "ann/a.md", i);
        assert_eq!(s, "unresolved", "{i}");
        assert!(p.is_none() && c.is_empty());
    }
}

#[test]
fn share_viewer_gets_no_hits_outside_share() {
    let (dir, store, cfg) = two_homes("share");
    let mut sh = UserShares::load(&dir).unwrap();
    sh.add("quinn", "quinn/plans/a.md", "ann", Access::Read, 10).unwrap();
    sh.save(&dir).unwrap();
    let t = store.with_shares(&cfg, &cfg.session_principal("ann").unwrap(), 1_000).unwrap();
    // suffix hit only inside the share is fine; everything outside stays unresolved
    seed(&dir, "ann/c.md", "[[plans/a]] [[plans/b]] [[projects/van-ness-sale]] [[memory/secret/s]]");
    let want = ["resolved", "unresolved", "unresolved", "unresolved"];
    for (i, w) in want.iter().enumerate() {
        let (s, p, _) = status(&store, &t, "ann/c.md", i);
        assert_eq!(s, *w, "{i}");
        if i == 0 {
            assert_eq!(p.as_deref(), Some("quinn/plans/a.md"));
        }
    }
}
