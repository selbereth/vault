//! S8: a local recipient reads (never writes) the paths an owner shared through
//! `user-shares.toml`, and nothing else in that owner's home.
use crate::common;

use std::fs;

use common::{seed, test_root};
use vault::config::{hash_token, Access, Config, Token};
use vault::store::{Limits, Store};
use vault::user_shares::{self, UserShares};

const ANN_ROOT: &str = "ann-root-token-sharing-store-0001";
const ANN_NARROW: &str = "ann-narrow-token-sharing-store-0001";
const ANN_OWN: &str = "ann-own-token-sharing-store-0001";
const NOW: u64 = 1_000;

fn fixture(name: &str) -> (std::path::PathBuf, Store, Config) {
    let dir = test_root().join(format!("sst-{name}"));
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

[[users]]
name = "rootie"
grants = [{{ folder = "", access = "readwrite" }}]

[[users]]
name = "gone"
grants = [{{ folder = "gone", access = "readwrite" }}]

[[tokens]]
label = "ann-root"
user = "ann"
sha256 = "{r}"
grants = [{{ folder = "", access = "readwrite" }}]

[[tokens]]
label = "ann-narrow"
user = "ann"
sha256 = "{n}"
grants = [{{ folder = "ann/sub", access = "readwrite" }}]

[[tokens]]
label = "ann-own"
user = "ann"
sha256 = "{o}"
grants = [{{ folder = "ann", access = "read" }}]
"#,
        r = hash_token(ANN_ROOT),
        n = hash_token(ANN_NARROW),
        o = hash_token(ANN_OWN),
    );
    fs::write(dir.join("vault.toml"), cfg).unwrap();
    seed(&dir, "nick/plans/a.md", "plan a\n");
    seed(&dir, "nick/plans/deep/d.md", "deep\n");
    seed(&dir, "nick/plans2/x.md", "sibling folder\n");
    seed(&dir, "nick/secret.md", "secret\n");
    seed(&dir, "nick/other/o.md", "other\n");
    seed(&dir, "ann/own.md", "ann\n");
    seed(&dir, "ann/sub/s.md", "sub\n");
    seed(&dir, "gone/g.md", "gone note\n");
    seed(&dir, "sam/s.md", "sam private\n");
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

/// The recipient principal with its shares applied.
fn with(cfg: &Config, store: &Store, t: Token) -> Token {
    store.with_shares(cfg, &t, NOW).expect("with_shares")
}

fn ann(cfg: &Config, store: &Store) -> Token {
    with(cfg, store, cfg.session_principal("ann").unwrap())
}

fn names(store: &Store, t: &Token, folder: &str) -> Vec<String> {
    store.list(t, folder).unwrap().entries.into_iter().map(|e| e.name).collect()
}

#[test]
fn read_allowed_file_and_folder() {
    let (dir, store, cfg) = fixture("read");
    add(&dir, "nick", "nick/plans", "ann");
    add(&dir, "nick", "nick/other/o.md", "ann");
    let a = ann(&cfg, &store);
    assert_eq!(store.read(&a, "nick/plans/a.md").unwrap().content, "plan a\n");
    assert_eq!(store.read(&a, "nick/plans/deep/d.md").unwrap().content, "deep\n");
    assert_eq!(store.read(&a, "nick/other/o.md").unwrap().content, "other\n");
    assert_eq!(names(&store, &a, "nick/plans"), vec!["a.md", "deep"]);
    // own home still works
    assert_eq!(store.read(&a, "ann/own.md").unwrap().content, "ann\n");
}

#[test]
fn listing_shows_only_the_chain_to_the_shared_path() {
    let (dir, store, cfg) = fixture("chain");
    add(&dir, "nick", "nick/other/o.md", "ann");
    let a = ann(&cfg, &store);
    assert_eq!(names(&store, &a, "nick"), vec!["other"]);
    assert_eq!(names(&store, &a, "nick/other"), vec!["o.md"]);
    // the root shows the owner home folder only as the chain, not siblings of the chain
    let root = names(&store, &a, "");
    assert!(root.contains(&"nick".to_string()));
    assert!(!root.contains(&"sam".to_string()));
    assert!(!root.contains(&"gone".to_string()));
    assert!(store.list(&a, "nick/plans").is_err());
}

#[test]
fn sibling_and_parent_children_refused() {
    let (dir, store, cfg) = fixture("sibling");
    add(&dir, "nick", "nick/plans/a.md", "ann");
    add(&dir, "nick", "nick/plans/deep", "ann");
    let a = ann(&cfg, &store);
    assert!(store.read(&a, "nick/plans/a.md").is_ok());
    assert!(store.read(&a, "nick/secret.md").is_err());
    assert!(store.read(&a, "nick/plans2/x.md").is_err());
    assert!(store.read(&a, "nick/other/o.md").is_err());
    assert!(store.list(&a, "nick/plans2").is_err());
    assert_eq!(names(&store, &a, "nick"), vec!["plans"]);
    assert_eq!(names(&store, &a, "nick/plans"), vec!["a.md", "deep"]);
}

#[test]
fn writes_refused_whatever_the_recipient_grants() {
    let (dir, store, cfg) = fixture("write");
    add(&dir, "nick", "nick/plans", "rootie");
    add(&dir, "nick", "nick/plans", "ann");
    for who in ["rootie", "ann"] {
        let t = with(&cfg, &store, cfg.session_principal(who).unwrap());
        assert!(store.read(&t, "nick/plans/a.md").is_ok());
        assert!(store.write(&t, "nick/plans/a.md", "x", false, None).is_err());
        assert!(store.write(&t, "nick/plans/new.md", "x", false, None).is_err());
        assert!(store.edit(&t, "nick/plans/a.md", "plan", "PLAN", None).is_err());
        assert!(store.delete(&t, "nick/plans/a.md").is_err());
        assert!(store.move_note(&t, "nick/plans/a.md", &format!("{who}/a.md"), false).is_err());
        assert!(store.move_note(&t, &format!("{who}/own.md"), "nick/plans/m.md", false).is_err());
        assert!(user_shares::create(&cfg, &store, &t, "nick/plans/a.md", "sam", Access::Read, NOW).is_err());
    }
    assert_eq!(fs::read_to_string(dir.join("notes/nick/plans/a.md")).unwrap(), "plan a\n");
    assert!(!dir.join("notes/nick/plans/new.md").exists());
    assert_eq!(UserShares::load(&dir).unwrap().shares.len(), 2);
    // the recipient still writes in the own home
    let t = with(&cfg, &store, cfg.session_principal("ann").unwrap());
    store.write(&t, "ann/new.md", "mine", false, None).unwrap();
}

#[test]
fn revoked_row_refused() {
    let (dir, store, cfg) = fixture("revoked");
    let id = add(&dir, "nick", "nick/plans", "ann");
    assert!(store.read(&ann(&cfg, &store), "nick/plans/a.md").is_ok());
    let mut t = UserShares::load(&dir).unwrap();
    assert!(t.revoke(&id, "nick", 500));
    t.save(&dir).unwrap();
    let a = ann(&cfg, &store);
    assert!(store.read(&a, "nick/plans/a.md").is_err());
    assert!(store.list(&a, "nick").is_err());
}

#[test]
fn disabled_owner_refused_and_back_when_enabled() {
    let (dir, store, cfg) = fixture("disabled");
    add(&dir, "gone", "gone/g.md", "ann");
    assert_eq!(store.read(&ann(&cfg, &store), "gone/g.md").unwrap().content, "gone note\n");
    let text = fs::read_to_string(dir.join("vault.toml")).unwrap().replace(
        "name = \"gone\"\n",
        "name = \"gone\"\nstatus = \"disabled\"\n",
    );
    fs::write(dir.join("vault.toml"), text).unwrap();
    let cfg2 = Config::load(&dir.join("vault.toml")).unwrap();
    let a = with(&cfg2, &store, cfg2.session_principal("ann").unwrap());
    assert!(store.read(&a, "gone/g.md").is_err());
}

#[test]
fn owner_who_lost_access_to_the_path_refused() {
    let (dir, store, cfg) = fixture("lost");
    // row for a path the owner's own grants do not cover (e.g. grants were cut after sharing)
    add(&dir, "nick", "nick/plans", "ann");
    let text = fs::read_to_string(dir.join("vault.toml")).unwrap().replace(
        "name = \"nick\"\ngrants = [{ folder = \"nick\", access = \"readwrite\" }]",
        "name = \"nick\"\ngrants = [{ folder = \"nick/other\", access = \"readwrite\" }]",
    );
    fs::write(dir.join("vault.toml"), text).unwrap();
    let cfg2 = Config::load(&dir.join("vault.toml")).unwrap();
    let a = with(&cfg2, &store, cfg2.session_principal("ann").unwrap());
    assert!(store.read(&a, "nick/plans/a.md").is_err());
    let _ = cfg;
}

#[test]
fn deleted_path_is_404_never_other_data() {
    let (dir, store, cfg) = fixture("deleted");
    add(&dir, "nick", "nick/plans/a.md", "ann");
    fs::remove_file(dir.join("notes/nick/plans/a.md")).unwrap();
    let a = ann(&cfg, &store);
    let e = store.read(&a, "nick/plans/a.md").unwrap_err();
    assert_eq!(e.status(), 404, "{e:?}");
    // another user's file at a lookalike path stays hidden
    assert!(store.read(&a, "sam/s.md").is_err());
    assert!(store.read(&a, "nick/secret.md").is_err());
}

#[test]
fn admin_gets_nothing_extra() {
    let (dir, store, cfg) = fixture("admin");
    add(&dir, "nick", "nick/plans", "ann");
    let sam = with(&cfg, &store, cfg.session_principal("sam").unwrap());
    assert!(store.read(&sam, "nick/plans/a.md").is_err());
    assert!(store.list(&sam, "nick").is_err());
    assert!(store.read(&sam, "sam/s.md").is_ok());
    // a row naming the admin as grantee still opens only that path
    add(&dir, "nick", "nick/other/o.md", "sam");
    let sam = with(&cfg, &store, cfg.session_principal("sam").unwrap());
    assert!(store.read(&sam, "nick/other/o.md").is_ok());
    assert!(store.read(&sam, "nick/secret.md").is_err());
    assert!(store.read(&sam, "nick/plans/a.md").is_err());
}

#[test]
fn narrowed_token_cannot_exceed() {
    let (dir, store, cfg) = fixture("narrow");
    add(&dir, "nick", "nick/plans", "ann");
    // token limited to ann/sub: sees neither the share nor ann/own.md
    let n = with(&cfg, &store, cfg.authenticate(ANN_NARROW).unwrap());
    assert!(store.read(&n, "nick/plans/a.md").is_err());
    assert!(store.read(&n, "ann/own.md").is_err());
    assert!(store.read(&n, "ann/sub/s.md").is_ok());
    // a token limited to the own home (read) sees no share either
    let o = with(&cfg, &store, cfg.authenticate(ANN_OWN).unwrap());
    assert!(store.read(&o, "nick/plans/a.md").is_err());
    assert!(store.read(&o, "ann/own.md").is_ok());
    // the root token is cut down to the user, plus the shares, read only
    let r = with(&cfg, &store, cfg.authenticate(ANN_ROOT).unwrap());
    assert!(store.read(&r, "nick/plans/a.md").is_ok());
    assert!(store.read(&r, "nick/secret.md").is_err());
    assert!(store.read(&r, "sam/s.md").is_err());
    assert!(store.write(&r, "nick/plans/a.md", "x", false, None).is_err());
    assert!(store.write(&r, "ann/ok.md", "x", false, None).is_ok());
}

#[test]
fn other_homes_stay_hidden() {
    let (dir, store, cfg) = fixture("hidden");
    add(&dir, "nick", "nick/plans", "ann");
    let a = ann(&cfg, &store);
    assert!(store.read(&a, "sam/s.md").is_err());
    assert!(store.read(&a, "gone/g.md").is_err());
    assert!(store.list(&a, "sam").is_err());
    // a share made to someone else opens nothing for ann
    add(&dir, "gone", "gone/g.md", "rootie");
    let a = ann(&cfg, &store);
    assert!(store.read(&a, "gone/g.md").is_err());
}

#[test]
fn quota_is_not_charged_to_the_recipient() {
    let (dir, store, cfg) = fixture("quota");
    seed(&dir, "nick/plans/big.md", &"x".repeat(5000));
    add(&dir, "nick", "nick/plans", "rootie");
    let mut lim = Limits::default();
    lim.quotas.insert("rootie".to_string(), 2000);
    store.set_limits(lim);
    let r = with(&cfg, &store, cfg.session_principal("rootie").unwrap());
    assert!(store.read(&r, "nick/plans/big.md").is_ok());
    // 5000 shared bytes would exceed the 2000 byte quota if they were charged to the recipient
    store.write(&r, "rootie/n.md", "small note", false, None).expect("quota not charged");
}
