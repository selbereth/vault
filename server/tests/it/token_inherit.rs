//! A token with NO explicit grants inherits its user's CURRENT grants (live), never more.
//! A token with explicit grants stays narrower, exactly as before.
use crate::common;

use std::fs;

use common::{seed, test_root};
use vault::config::{hash_token, Access, Config, Grant};
use vault::store::Store;
use vault::user_shares::UserShares;
use vault::users_admin;

const NOW: u64 = 1_000;
const T_FULL: &str = "ann-inherit-token-0000000000001";
const T_NARROW: &str = "ann-narrow-token-00000000000001";
const T_BOB: &str = "bob-inherit-token-0000000000001";

fn toml(ann_grants: &str, ann_status: &str) -> String {
    format!(
        r#"
[[users]]
name = "quinn"
grants = [{{ folder = "quinn", access = "readwrite" }}]

[[users]]
name = "ann"
status = "{ann_status}"
grants = [{ann_grants}]

[[users]]
name = "bob"
grants = [{{ folder = "bob", access = "readwrite" }}]

[[tokens]]
label = "inherit"
user = "ann"
sha256 = "{full}"

[[tokens]]
label = "narrow"
user = "ann"
sha256 = "{narrow}"
grants = [{{ folder = "ann/docs", access = "read" }}]

[[tokens]]
label = "bobfull"
user = "bob"
sha256 = "{bob}"
"#,
        full = hash_token(T_FULL),
        narrow = hash_token(T_NARROW),
        bob = hash_token(T_BOB),
    )
}

const ANN_BOTH: &str = r#"{ folder = "ann", access = "readwrite" }, { folder = "pub", access = "read" }"#;

fn fixture(name: &str) -> (Store, std::path::PathBuf) {
    let dir = test_root().join(format!("ti-{name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("notes")).unwrap();
    fs::write(dir.join("vault.toml"), toml(ANN_BOTH, "active")).unwrap();
    seed(&dir, "ann/own.md", "ann\n");
    seed(&dir, "ann/docs/d.md", "doc\n");
    seed(&dir, "pub/p.md", "pub\n");
    seed(&dir, "bob/b.md", "bob\n");
    seed(&dir, "extra/e.md", "extra\n");
    seed(&dir, "quinn/plans/a.md", "plan a\n");
    (Store::open(&dir).unwrap(), dir)
}

fn load(dir: &std::path::Path) -> Config {
    Config::load(&dir.join("vault.toml")).unwrap()
}

fn principal(cfg: &Config, store: &Store, bearer: &str) -> Option<vault::config::Token> {
    let t = cfg.authenticate(bearer)?;
    Some(store.with_shares(cfg, &t, NOW).expect("with_shares"))
}

#[test]
fn no_grants_token_reads_the_users_home_and_grants() {
    let (store, dir) = fixture("home");
    let cfg = load(&dir);
    let t = principal(&cfg, &store, T_FULL).expect("token works");
    assert_eq!(store.read(&t, "ann/own.md").unwrap().content, "ann\n");
    assert_eq!(store.read(&t, "pub/p.md").unwrap().content, "pub\n");
    assert!(store.write(&t, "ann/new.md", "x\n", false, None).is_ok());
    assert!(store.write(&t, "pub/new.md", "x\n", false, None).is_err(), "read-only grant stays read-only");
}

#[test]
fn no_grants_token_cannot_reach_other_homes() {
    let (store, dir) = fixture("others");
    let cfg = load(&dir);
    let t = principal(&cfg, &store, T_FULL).unwrap();
    assert!(store.read(&t, "bob/b.md").is_err());
    assert!(store.read(&t, "quinn/plans/a.md").is_err());
}

#[test]
fn no_grants_token_follows_a_later_grant_change_both_ways() {
    let (store, dir) = fixture("live");
    let cfg = load(&dir);
    let t = principal(&cfg, &store, T_FULL).unwrap();
    assert!(store.read(&t, "pub/p.md").is_ok());
    // Cut: the user loses `pub`; the same bearer loses it at once.
    fs::write(dir.join("vault.toml"), toml(r#"{ folder = "ann", access = "readwrite" }"#, "active")).unwrap();
    let cfg = load(&dir);
    let t = principal(&cfg, &store, T_FULL).unwrap();
    assert!(store.read(&t, "pub/p.md").is_err());
    assert!(store.read(&t, "ann/own.md").is_ok());
    // Gain: the user gets the new folder `extra` read-only; the token has it.
    fs::write(
        dir.join("vault.toml"),
        toml(r#"{ folder = "ann", access = "readwrite" }, { folder = "extra", access = "read" }"#, "active"),
    )
    .unwrap();
    let cfg = load(&dir);
    let t = principal(&cfg, &store, T_FULL).unwrap();
    assert_eq!(store.read(&t, "extra/e.md").unwrap().content, "extra\n");
}

#[test]
fn no_grants_token_dies_with_a_disabled_user() {
    let (_store, dir) = fixture("dis");
    fs::write(dir.join("vault.toml"), toml(ANN_BOTH, "disabled")).unwrap();
    let cfg = load(&dir);
    assert!(cfg.authenticate(T_FULL).is_none());
    assert!(cfg.authenticate(T_NARROW).is_none());
}

#[test]
fn narrowed_token_is_unchanged() {
    let (store, dir) = fixture("narrow");
    let cfg = load(&dir);
    let t = principal(&cfg, &store, T_NARROW).unwrap();
    assert_eq!(store.read(&t, "ann/docs/d.md").unwrap().content, "doc\n");
    assert!(store.read(&t, "ann/own.md").is_err());
    assert!(store.read(&t, "pub/p.md").is_err());
    assert!(store.write(&t, "ann/docs/x.md", "x\n", false, None).is_err(), "read-only narrowing holds");
    // Narrowed token whose user lost the folder gets nothing, never everything.
    fs::write(dir.join("vault.toml"), toml(r#"{ folder = "pub", access = "read" }"#, "active")).unwrap();
    let cfg = load(&dir);
    let t = principal(&cfg, &store, T_NARROW).unwrap();
    assert!(t.grants.is_empty());
    assert!(store.read(&t, "pub/p.md").is_err());
}

#[test]
fn no_grants_token_sees_shares_narrowed_token_does_not() {
    let (store, dir) = fixture("shares");
    let mut s = UserShares::load(&dir).unwrap();
    s.add("quinn", "quinn/plans", "ann", Access::Read, 10).unwrap();
    s.save(&dir).unwrap();
    let cfg = load(&dir);
    let t = principal(&cfg, &store, T_FULL).unwrap();
    assert_eq!(store.read(&t, "quinn/plans/a.md").unwrap().content, "plan a\n");
    let n = principal(&cfg, &store, T_NARROW).unwrap();
    assert!(store.read(&n, "quinn/plans/a.md").is_err());
    let b = principal(&cfg, &store, T_BOB).unwrap();
    assert!(store.read(&b, "quinn/plans/a.md").is_err());
}

#[test]
fn issue_token_without_grants_is_full_and_only_for_oneself() {
    let (store, dir) = fixture("issue");
    let mut cfg = load(&dir);
    let secret = users_admin::issue_token_by(&mut cfg, Some("ann"), "ann", "mine", vec![], None, false, NOW).unwrap();
    // Round trip through the file: an empty grants list is stored and means full.
    cfg.save(&dir.join("vault.toml")).unwrap();
    let cfg = load(&dir);
    let t = principal(&cfg, &store, &secret).unwrap();
    assert!(store.read(&t, "ann/own.md").is_ok());
    assert!(store.read(&t, "bob/b.md").is_err());
    // An admin cannot mint a home-reaching (inheriting) token for someone else.
    let mut cfg = load(&dir);
    let r = users_admin::issue_token_by(&mut cfg, Some("quinn"), "ann", "theirs", vec![], None, false, NOW);
    assert!(r.is_err());
    // Explicit narrowing is still checked against the user.
    let r = users_admin::issue_token_by(
        &mut cfg, Some("ann"), "ann", "wide", vec![Grant { folder: "pub".into(), access: Access::ReadWrite }], None, false, NOW,
    );
    assert!(r.is_err(), "a token cannot exceed its user");
    let listed = users_admin::list_tokens(&cfg, Some("ann"));
    assert!(listed.iter().any(|t| t.label == "inherit" && t.grants.is_empty()));
}
