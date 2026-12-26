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
name = "morgan"
role = "admin"
grants = [{{ folder = "", access = "readwrite" }}]

[[users]]
name = "quinn"
grants = [{{ folder = "quinn", access = "readwrite" }}]

[[users]]
name = "ann"
grants = [{{ folder = "ann", access = "readwrite" }}]

[[tokens]]
label = "morgan-root"
user = "morgan"
sha256 = "{s}"
grants = [{{ folder = "", access = "readwrite" }}]
"#,
        s = hash_token("morgan-root-token-sharing-find-0001"),
    );
    fs::write(dir.join("vault.toml"), cfg).unwrap();
    seed(&dir, "quinn/plans/a.md", "# Plan A\nshared marker zebra\nsee [[secret]] and [[Own]]\n");
    seed(&dir, "quinn/plans/deep/d.md", "deep zebra\n");
    seed(&dir, "quinn/secret.md", "# Secret Note\nhidden quokka\nlinks to [[a]]\n");
    seed(&dir, "quinn/plans2/x.md", "sibling quokka tagged #hidden\nlinks [[a]]\n");
    seed(&dir, "ann/own.md", "# Own\nann note links [[a]] and [[secret]]\n");
    seed(&dir, "morgan/s.md", "morgan private quokka\n");
    let store = Store::open(&dir).unwrap();
    let c = Config::load(&dir.join("vault.toml")).unwrap();
    (dir, store, c)
}

fn share(dir: &std::path::Path, path: &str, grantee: &str) {
    let mut t = UserShares::load(dir).unwrap();
    t.add("quinn", path, grantee, Access::Read, 10).unwrap();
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
    share(&dir, "quinn/plans", "ann");
    let a = ann(&cfg, &store);
    let mut h = hit_paths(&store, &a, "zebra");
    h.sort();
    assert_eq!(h, vec!["quinn/plans/a.md", "quinn/plans/deep/d.md"]);
    // term only in unshared owner notes: nothing, in any form
    assert!(hit_paths(&store, &a, "quokka").is_empty());
    assert!(hit_paths(&store, &a, "hidden").is_empty());
    assert!(hit_paths(&store, &a, "quokka zebra").iter().all(|p| p.starts_with("quinn/plans/")));
    // own home still searchable
    assert_eq!(hit_paths(&store, &a, "ann note"), vec!["ann/own.md"]);
}

#[test]
fn snippets_do_not_cross_into_unshared_paths() {
    let (dir, store, cfg) = fixture("snip");
    share(&dir, "quinn/plans/a.md", "ann");
    let a = ann(&cfg, &store);
    let r = store.search(&a, "note", None).unwrap();
    for h in &r.hits {
        assert!(h.path == "ann/own.md" || h.path == "quinn/plans/a.md", "leaked {}", h.path);
        assert!(!h.text.contains("quokka"));
    }
    // searching inside the owner home folder is limited to the share
    let r = store.search(&a, "quokka", Some("quinn")).unwrap();
    assert!(r.hits.is_empty());
}

#[test]
fn find_lists_only_shared() {
    let (dir, store, cfg) = fixture("find");
    share(&dir, "quinn/plans", "ann");
    let a = ann(&cfg, &store);
    let all = find_paths(&store, &a, &fq(""));
    for p in &all {
        assert!(
            p.starts_with("ann") || p == "quinn" || p == "quinn/plans" || p.starts_with("quinn/plans/"),
            "leaked {p}"
        );
    }
    assert!(all.iter().any(|p| p == "quinn/plans/a.md"));
    assert!(!all.iter().any(|p| p.contains("secret") || p.contains("plans2")));
    let mut q = fq("");
    q.glob = Some("secret*".into());
    assert!(find_paths(&store, &a, &q).is_empty());
    let mut q = fq("");
    q.glob = Some("x.md".into());
    assert!(find_paths(&store, &a, &q).is_empty());
    assert!(store.find(&a, &fq("quinn/plans2")).is_err());
    // frontmatter filter does not reach unshared notes
    let mut q = fq("");
    q.with_frontmatter = true;
    assert!(!find_paths(&store, &a, &q).iter().any(|p| p == "quinn/secret.md"));
}

#[test]
fn backlinks_exclude_unshared_owner_notes() {
    let (dir, store, cfg) = fixture("back");
    share(&dir, "quinn/plans/a.md", "ann");
    let a = ann(&cfg, &store);
    let b = store.backlinks(&a, "quinn/plans/a.md").unwrap();
    let srcs: Vec<&str> = b.backlinks.iter().map(|x| x.path.as_str()).collect();
    assert_eq!(srcs, vec!["ann/own.md"], "only the recipient's own note links in");
    assert!(store.backlinks(&a, "quinn/secret.md").is_err());
}

#[test]
fn link_resolution_does_not_reveal_unshared_titles() {
    let (dir, store, cfg) = fixture("links");
    share(&dir, "quinn/plans/a.md", "ann");
    let a = ann(&cfg, &store);
    let r = store.read(&a, "ann/own.md").unwrap();
    let json = serde_json::to_string(&r).unwrap();
    assert!(!json.contains("quinn/secret.md"), "{json}");
    let r = store.read(&a, "quinn/plans/a.md").unwrap();
    let json = serde_json::to_string(&r).unwrap();
    assert!(!json.contains("quinn/secret.md"), "{json}");
}

#[test]
fn quota_unchanged_for_recipient() {
    let (dir, store, cfg) = fixture("quota");
    seed(&dir, "quinn/plans/big.md", &"x".repeat(5000));
    share(&dir, "quinn/plans", "ann");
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
    let morgan = cfg.session_principal("morgan").unwrap();
    assert!(hit_paths(&store, &morgan, "quokka").iter().all(|p| p == "morgan/s.md"));
    assert!(!find_paths(&store, &morgan, &fq("")).iter().any(|p| p.starts_with("quinn/") || p.starts_with("ann/")));
    assert!(store.find(&morgan, &fq("quinn")).is_err());
}
