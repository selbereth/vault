//! S9: find/search/backlinks for a recipient with shares applied see the recipient's home plus the
//! shared paths only, never other notes of the owner. Quota is unchanged for the recipient.
use crate::common;

use std::fs;

use common::{seed, test_root};
use vault::config::{hash_token, Access, Config, Token};
use vault::find::FindQuery;
use vault::store::{Limits, Store};
use vault::user_shares::UserShares;

const NOW: u64 = 1_000;

fn fixture(name: &str) -> (std::path::PathBuf, Store, Config) {
    let dir = test_root().join(format!("sf-{name}"));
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
label = "sam-root"
user = "sam"
sha256 = "{s}"
grants = [{{ folder = "", access = "readwrite" }}]
"#,
        s = hash_token("sam-root-token-sharing-find-0001"),
    );
    fs::write(dir.join("vault.toml"), cfg).unwrap();
    seed(&dir, "nick/plans/a.md", "# Plan A\nshared marker zebra\nsee [[secret]] and [[Own]]\n");
    seed(&dir, "nick/plans/deep/d.md", "deep zebra\n");
    seed(&dir, "nick/secret.md", "# Secret Note\nhidden quokka\nlinks to [[a]]\n");
    seed(&dir, "nick/plans2/x.md", "sibling quokka tagged #hidden\nlinks [[a]]\n");
    seed(&dir, "ann/own.md", "# Own\nann note links [[a]] and [[secret]]\n");
    seed(&dir, "sam/s.md", "sam private quokka\n");
    let store = Store::open(&dir).unwrap();
    let c = Config::load(&dir.join("vault.toml")).unwrap();
    (dir, store, c)
}

fn share(dir: &std::path::Path, path: &str, grantee: &str) {
    let mut t = UserShares::load(dir).unwrap();
    t.add("nick", path, grantee, Access::Read, 10).unwrap();
    t.save(dir).unwrap();
}

fn ann(cfg: &Config, store: &Store) -> Token {
    store.with_shares(cfg, &cfg.session_principal("ann").unwrap(), NOW).unwrap()
}

fn fq(folder: &str) -> FindQuery {
    FindQuery { folder: folder.to_string(), ..Default::default() }
}

fn hit_paths(store: &Store, t: &Token, q: &str) -> Vec<String> {
    store.search(t, q, None).unwrap().hits.into_iter().map(|h| h.path).collect()
}

fn find_paths(store: &Store, t: &Token, q: &FindQuery) -> Vec<String> {
    store.find(t, q).unwrap()["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["path"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn recipient_search_finds_shared_not_siblings() {
    let (dir, store, cfg) = fixture("search");
    share(&dir, "nick/plans", "ann");
    let a = ann(&cfg, &store);
    let mut h = hit_paths(&store, &a, "zebra");
    h.sort();
    assert_eq!(h, vec!["nick/plans/a.md", "nick/plans/deep/d.md"]);
    // term only in unshared owner notes: nothing, in any form
    assert!(hit_paths(&store, &a, "quokka").is_empty());
    assert!(hit_paths(&store, &a, "hidden").is_empty());
    assert!(hit_paths(&store, &a, "quokka zebra").iter().all(|p| p.starts_with("nick/plans/")));
    // own home still searchable
    assert_eq!(hit_paths(&store, &a, "ann note"), vec!["ann/own.md"]);
}

#[test]
fn snippets_do_not_cross_into_unshared_paths() {
    let (dir, store, cfg) = fixture("snip");
    share(&dir, "nick/plans/a.md", "ann");
    let a = ann(&cfg, &store);
    let r = store.search(&a, "note", None).unwrap();
    for h in &r.hits {
        assert!(h.path == "ann/own.md" || h.path == "nick/plans/a.md", "leaked {}", h.path);
        assert!(!h.text.contains("quokka"));
    }
    // searching inside the owner home folder is limited to the share
    let r = store.search(&a, "quokka", Some("nick")).unwrap();
    assert!(r.hits.is_empty());
}

#[test]
fn find_lists_only_shared() {
    let (dir, store, cfg) = fixture("find");
    share(&dir, "nick/plans", "ann");
    let a = ann(&cfg, &store);
    let all = find_paths(&store, &a, &fq(""));
    for p in &all {
        assert!(
            p.starts_with("ann") || p == "nick" || p == "nick/plans" || p.starts_with("nick/plans/"),
            "leaked {p}"
        );
    }
    assert!(all.iter().any(|p| p == "nick/plans/a.md"));
    assert!(!all.iter().any(|p| p.contains("secret") || p.contains("plans2")));
    let mut q = fq("");
    q.glob = Some("secret*".into());
    assert!(find_paths(&store, &a, &q).is_empty());
    let mut q = fq("");
    q.glob = Some("x.md".into());
    assert!(find_paths(&store, &a, &q).is_empty());
    assert!(store.find(&a, &fq("nick/plans2")).is_err());
    // frontmatter filter does not reach unshared notes
    let mut q = fq("");
    q.with_frontmatter = true;
    assert!(!find_paths(&store, &a, &q).iter().any(|p| p == "nick/secret.md"));
}

#[test]
fn backlinks_exclude_unshared_owner_notes() {
    let (dir, store, cfg) = fixture("back");
    share(&dir, "nick/plans/a.md", "ann");
    let a = ann(&cfg, &store);
    let b = store.backlinks(&a, "nick/plans/a.md").unwrap();
    let srcs: Vec<&str> = b.backlinks.iter().map(|x| x.path.as_str()).collect();
    assert_eq!(srcs, vec!["ann/own.md"], "only the recipient's own note links in");
    assert!(store.backlinks(&a, "nick/secret.md").is_err());
}

#[test]
fn link_resolution_does_not_reveal_unshared_titles() {
    let (dir, store, cfg) = fixture("links");
    share(&dir, "nick/plans/a.md", "ann");
    let a = ann(&cfg, &store);
    let r = store.read(&a, "ann/own.md").unwrap();
    let json = serde_json::to_string(&r).unwrap();
    assert!(!json.contains("nick/secret.md"), "{json}");
    let r = store.read(&a, "nick/plans/a.md").unwrap();
    let json = serde_json::to_string(&r).unwrap();
    assert!(!json.contains("nick/secret.md"), "{json}");
}

#[test]
fn quota_unchanged_for_recipient() {
    let (dir, store, cfg) = fixture("quota");
    seed(&dir, "nick/plans/big.md", &"x".repeat(5000));
    share(&dir, "nick/plans", "ann");
    let mut lim = Limits::default();
    lim.quotas.insert("ann".to_string(), 2000);
    store.set_limits(lim);
    let a = ann(&cfg, &store);
    assert!(!hit_paths(&store, &a, "zebra").is_empty());
    store.write(&a, "ann/n.md", "small note", false, None).expect("shared bytes not charged to ann");
}

#[test]
fn admin_without_shares_finds_nothing_in_other_homes() {
    let (_dir, store, cfg) = fixture("admin");
    let sam = cfg.session_principal("sam").unwrap();
    assert!(hit_paths(&store, &sam, "quokka").iter().all(|p| p == "sam/s.md"));
    assert!(!find_paths(&store, &sam, &fq("")).iter().any(|p| p.starts_with("nick/") || p.starts_with("ann/")));
    assert!(store.find(&sam, &fq("nick")).is_err());
}
