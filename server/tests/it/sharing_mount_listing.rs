//! S18: the root list shows local shares (`@owner`) next to peer mounts, and a local user name
//! always wins over a peer alias of the same name.
use crate::common;

use std::fs;

use common::{seed, test_root};
use vault::{
    config::{hash_token, Access, Config, Token},
    peer::{
        identity::Identity,
        mounts::{self, UserAliases},
        registry::Registry,
    },
    store::Store,
    user_shares::UserShares,
};

const ANN: &str = "ann-token-sharing-mount-listing-01";
const NOW: u64 = 1_000;

fn fixture(name: &str) -> (std::path::PathBuf, Store, Config) {
    let dir = test_root().join(format!("sml-{name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("notes")).unwrap();
    let cfg = format!(
        r#"
[peer]
host = "me.example"

[[users]]
name = "morgan"
role = "admin"
grants = [{{ folder = "", access = "readwrite" }}]

[[users]]
name = "ann"
grants = [{{ folder = "", access = "readwrite" }}]

[[users]]
name = "quinn"
grants = [{{ folder = "quinn", access = "readwrite" }}]

[[users]]
name = "gone"
status = "disabled"
grants = [{{ folder = "gone", access = "readwrite" }}]

[[users]]
name = "old"
grants = [{{ folder = "old", access = "readwrite" }}]

[[tokens]]
label = "ann"
user = "ann"
sha256 = "{a}"
grants = [{{ folder = "", access = "readwrite" }}]
"#,
        a = hash_token(ANN),
    );
    fs::write(dir.join("vault.toml"), cfg).unwrap();
    seed(&dir, "quinn/plans/a.md", "plan\n");
    seed(&dir, "gone/g.md", "g\n");
    seed(&dir, "ann/own.md", "own\n");
    // A revoked peer needs no network call to be listed.
    let mut reg = Registry::default();
    reg.add_pending("old.example", &Identity::from_seed([9; 32]).public_b64(), Some("bob"), &[], NOW).unwrap();
    reg.approve("old.example", "test", NOW).unwrap();
    reg.revoke("old.example").unwrap();
    reg.save(&dir).unwrap();
    let store = Store::open(&dir).unwrap();
    let c = Config::load(&dir.join("vault.toml")).unwrap();
    (dir, store, c)
}

fn share(dir: &std::path::Path, owner: &str, path: &str, grantee: &str) -> String {
    let mut t = UserShares::load(dir).unwrap();
    let id = t.add(owner, path, grantee, Access::Read, 10).unwrap();
    t.save(dir).unwrap();
    id
}

fn ann(cfg: &Config) -> Token {
    cfg.authenticate(ANN).unwrap()
}

fn mount_names(store: &Store, t: &Token) -> Vec<String> {
    mounts::mount_listing(store, t).unwrap().iter().map(|r| r["mount"].as_str().unwrap().to_string()).collect()
}

#[test]
fn root_list_shows_local_owner_and_peer_mounts_together() {
    let (dir, store, cfg) = fixture("both");
    share(&dir, "quinn", "quinn/plans", "ann");
    let rows = mounts::mount_listing(&store, &ann(&cfg)).unwrap();
    let names: Vec<_> = rows.iter().map(|r| r["mount"].as_str().unwrap().to_string()).collect();
    assert_eq!(names, vec!["@bob/", "@quinn/"], "{rows:?}");
    let local = &rows[1];
    assert_eq!(local["kind"], "local");
    assert_eq!(local["alias"], "quinn");
    assert_eq!(local["status"], "active");
    assert_eq!(local["granted"][0]["path"], "@quinn/plans");
    assert_eq!(local["granted"][0]["access"], "read");
    assert!(rows[0].get("kind").is_none(), "peer rows keep their shape");
}

#[test]
fn one_entry_per_owner_even_with_two_shares() {
    let (dir, store, cfg) = fixture("one");
    share(&dir, "quinn", "quinn/plans", "ann");
    share(&dir, "quinn", "quinn/plans/a.md", "ann");
    let n = mount_names(&store, &ann(&cfg)).iter().filter(|m| *m == "@quinn/").count();
    assert_eq!(n, 1);
}

#[test]
fn revoked_share_owner_not_listed() {
    let (dir, store, cfg) = fixture("revoked");
    let id = share(&dir, "quinn", "quinn/plans", "ann");
    let mut t = UserShares::load(&dir).unwrap();
    assert!(t.revoke(&id, "quinn", 20));
    t.save(&dir).unwrap();
    assert_eq!(mount_names(&store, &ann(&cfg)), vec!["@bob/"]);
}

#[test]
fn disabled_owner_and_own_shares_not_listed() {
    let (dir, store, cfg) = fixture("disabled");
    share(&dir, "gone", "gone", "ann");
    share(&dir, "ann", "ann/own.md", "ann");
    share(&dir, "quinn", "quinn/plans", "morgan");
    assert_eq!(mount_names(&store, &ann(&cfg)), vec!["@bob/"]);
}

#[test]
fn no_local_shares_leaves_peer_listing_unchanged() {
    let (_dir, store, cfg) = fixture("none");
    let rows = mounts::mount_listing(&store, &ann(&cfg)).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["mount"], "@bob/");
    assert!(rows[0].get("kind").is_none());
}

#[test]
fn local_user_name_beats_peer_alias() {
    let (dir, store, _cfg) = fixture("collide");
    // Hand-written state: a peer holding the alias "old", which is also a local user.
    let mut reg = Registry::load(&dir).unwrap();
    reg.add_pending("x.example", &Identity::from_seed([5; 32]).public_b64(), Some("old"), &[], NOW).unwrap();
    reg.approve("x.example", "test", NOW).unwrap();
    reg.revoke("x.example").unwrap();
    reg.save(&dir).unwrap();
    // Pure parse still sees a syntactically valid alias, the aware resolver does not.
    assert!(mounts::resolve("@old/x.md").is_some());
    assert!(mounts::resolve_for(&store, "@old/x.md").is_none());
    assert!(mounts::resolve_for(&store, "@OLD/x.md").is_none());
    assert!(mounts::resolve_for(&store, "@quinn/x.md").is_none());
    // A non-user alias still resolves to a peer mount.
    assert_eq!(mounts::resolve_for(&store, "@bob/x.md").unwrap().alias, "bob");
    // The colliding peer is not listed as a mount of the caller.
    let t = Token { label: "t".into(), user: "ann".into(), sha256: String::new(), grants: vec![vault::config::Grant { folder: "".into(), access: Access::Read }], private: Default::default() };
    assert!(!mount_names(&store, &t).contains(&"@old/".to_string()));
}

#[test]
fn alias_uniqueness_is_case_insensitive() {
    let reg = Registry::default();
    let mut book = UserAliases::default();
    let users = vec!["MORGAN".to_string()];
    let a = book.assign(&reg, &users, "ann", "p1.example", "morgan").unwrap();
    assert_eq!(a, "morgan-2", "alias equal to a local user in other case is not free");
    let err = book.rename(&reg, &users, "ann", "p1.example", "morgan");
    assert!(err.is_err());
}
