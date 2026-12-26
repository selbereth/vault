//! S50: a stored token that is not narrower than its user (every user grant covered by a token
//! grant) also sees the user's shares. A deliberately narrowed token does not, unless one of its
//! own grants covers the shared path. Shares stay read-only.
use crate::common;

use std::fs;

use common::{seed, test_root};
use vault::config::{hash_token, Access, Config};
use vault::store::Store;
use vault::user_shares::UserShares;

const NOW: u64 = 1_000;
const T_EXACT: &str = "ann-exact-token-reach-0000000001";
const T_DROP: &str = "ann-drop-token-reach-00000000001";
const T_ROOT: &str = "ann-root-token-reach-00000000001";
const T_COVER: &str = "ann-cover-token-reach-0000000001";
const T_BOB: &str = "bob-root-token-reach-00000000001";
const T_DIS: &str = "dis-exact-token-reach-0000000001";

fn fixture(name: &str) -> (Store, Config) {
    let dir = test_root().join(format!("str-{name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("notes")).unwrap();
    let cfg = format!(
        r#"
[[users]]
name = "quinn"
grants = [{{ folder = "quinn", access = "readwrite" }}]

[[users]]
name = "ann"
grants = [{{ folder = "ann", access = "readwrite" }}, {{ folder = "inbox/to-ann", access = "readwrite" }}]

[[users]]
name = "bob"
grants = [{{ folder = "bob", access = "readwrite" }}]

[[users]]
name = "dis"
status = "disabled"
grants = [{{ folder = "dis", access = "readwrite" }}]

[[tokens]]
label = "exact"
user = "ann"
sha256 = "{exact}"
grants = [{{ folder = "ann", access = "readwrite" }}, {{ folder = "inbox/to-ann", access = "readwrite" }}]

[[tokens]]
label = "drop"
user = "ann"
sha256 = "{drop}"
grants = [{{ folder = "ann", access = "readwrite" }}]

[[tokens]]
label = "root"
user = "ann"
sha256 = "{root}"
grants = [{{ folder = "", access = "readwrite" }}]

[[tokens]]
label = "cover"
user = "ann"
sha256 = "{cover}"
grants = [{{ folder = "", access = "read" }}]

[[tokens]]
label = "bob"
user = "bob"
sha256 = "{bob}"
grants = [{{ folder = "", access = "readwrite" }}]

[[tokens]]
label = "dis"
user = "dis"
sha256 = "{dis}"
grants = [{{ folder = "dis", access = "readwrite" }}]
"#,
        exact = hash_token(T_EXACT),
        drop = hash_token(T_DROP),
        root = hash_token(T_ROOT),
        cover = hash_token(T_COVER),
        bob = hash_token(T_BOB),
        dis = hash_token(T_DIS),
    );
    fs::write(dir.join("vault.toml"), cfg).unwrap();
    seed(&dir, "quinn/plans/a.md", "plan a\n");
    seed(&dir, "quinn/secret.md", "secret\n");
    seed(&dir, "ann/own.md", "ann\n");
    let mut t = UserShares::load(&dir).unwrap();
    t.add("quinn", "quinn/plans", "ann", Access::Read, 10).unwrap();
    t.add("quinn", "quinn/plans", "dis", Access::Read, 10).unwrap();
    t.save(&dir).unwrap();
    let store = Store::open(&dir).unwrap();
    let c = Config::load(&dir.join("vault.toml")).unwrap();
    (store, c)
}

fn principal(cfg: &Config, store: &Store, bearer: &str) -> Option<vault::config::Token> {
    let t = cfg.authenticate(bearer)?;
    Some(store.with_shares(cfg, &t, NOW).expect("with_shares"))
}

#[test]
fn token_with_exactly_the_user_grants_reads_the_share() {
    let (store, cfg) = fixture("exact");
    let t = principal(&cfg, &store, T_EXACT).unwrap();
    assert_eq!(store.read(&t, "quinn/plans/a.md").unwrap().content, "plan a\n");
    assert!(store.read(&t, "quinn/secret.md").is_err());
    assert_eq!(store.read(&t, "ann/own.md").unwrap().content, "ann\n");
}

#[test]
fn token_missing_one_user_grant_does_not() {
    let (store, cfg) = fixture("drop");
    let t = principal(&cfg, &store, T_DROP).unwrap();
    assert!(store.read(&t, "quinn/plans/a.md").is_err());
    assert_eq!(store.read(&t, "ann/own.md").unwrap().content, "ann\n");
}

#[test]
fn root_readwrite_token_reads_the_share() {
    let (store, cfg) = fixture("root");
    let t = principal(&cfg, &store, T_ROOT).unwrap();
    assert_eq!(store.read(&t, "quinn/plans/a.md").unwrap().content, "plan a\n");
    assert!(store.read(&t, "quinn/secret.md").is_err());
}

#[test]
fn narrowed_token_whose_own_grant_covers_the_path_still_reads() {
    let (store, cfg) = fixture("cover");
    let t = principal(&cfg, &store, T_COVER).unwrap();
    assert_eq!(store.read(&t, "quinn/plans/a.md").unwrap().content, "plan a\n");
}

#[test]
fn shared_path_stays_read_only_for_a_full_token() {
    let (store, cfg) = fixture("write");
    for b in [T_EXACT, T_ROOT] {
        let t = principal(&cfg, &store, b).unwrap();
        assert!(store.write(&t, "quinn/plans/a.md", "x", false, None).is_err());
        assert!(store.write(&t, "quinn/plans/new.md", "x", false, None).is_err());
        assert!(store.delete(&t, "quinn/plans/a.md").is_err());
    }
}

#[test]
fn token_of_another_user_cannot_see_them() {
    let (store, cfg) = fixture("other");
    let t = principal(&cfg, &store, T_BOB).unwrap();
    assert!(store.read(&t, "quinn/plans/a.md").is_err());
}

#[test]
fn disabled_user_token_sees_nothing() {
    let (store, cfg) = fixture("disabled");
    match principal(&cfg, &store, T_DIS) {
        None => {}
        Some(t) => assert!(store.read(&t, "quinn/plans/a.md").is_err()),
    }
}
