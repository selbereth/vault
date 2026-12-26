//! S7: policy for owner-made local shares (`user_shares::create`, `revoke`, `list_mine`).
use crate::common;

use std::fs;

use common::{seed, test_root};
use vault::config::{hash_token, Access, Config, Token};
use vault::store::Store;
use vault::user_shares::{self, UserShares};

const SAM: &str = "sam-root-token-sharing-rules-0001";
const NICK: &str = "nick-full-token-sharing-rules-0001";
const NICK_NARROW: &str = "nick-narrow-token-sharing-rules-0001";
const ANN: &str = "ann-own-token-sharing-rules-0001";

fn fixture(name: &str) -> (std::path::PathBuf, Store, Config) {
    let dir = test_root().join(format!("sr-{name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("notes")).unwrap();
    let cfg = format!(
        r#"
[[users]]
name = "sam"
role = "admin"
grants = [{{ folder = "", access = "readwrite" }}]

[[users]]
name = "NICK"
grants = [{{ folder = "nick", access = "readwrite" }}]

[[users]]
name = "ann"
grants = [{{ folder = "ann", access = "readwrite" }}]

[[users]]
name = "gone"
status = "disabled"
grants = [{{ folder = "gone", access = "readwrite" }}]

[[tokens]]
label = "sam-root"
user = "sam"
sha256 = "{s}"
grants = [{{ folder = "", access = "readwrite" }}]

[[tokens]]
label = "nick-full"
user = "NICK"
sha256 = "{n}"
grants = [{{ folder = "nick", access = "readwrite" }}]

[[tokens]]
label = "nick-narrow"
user = "NICK"
sha256 = "{nn}"
grants = [{{ folder = "nick/other", access = "readwrite" }}]

[[tokens]]
label = "ann-own"
user = "ann"
sha256 = "{a}"
grants = [{{ folder = "ann", access = "readwrite" }}]
"#,
        s = hash_token(SAM),
        n = hash_token(NICK),
        nn = hash_token(NICK_NARROW),
        a = hash_token(ANN),
    );
    fs::write(dir.join("vault.toml"), cfg).unwrap();
    seed(&dir, "nick/plans/a.md", "plan a\n");
    seed(&dir, "nick/pic.png", "not really a png");
    seed(&dir, "nick/other/o.md", "other\n");
    seed(&dir, "ann/own.md", "ann\n");
    let store = Store::open(&dir).unwrap();
    let c = Config::load(&dir.join("vault.toml")).unwrap();
    (dir, store, c)
}

fn session(cfg: &Config, user: &str) -> Token {
    cfg.session_principal(user).expect("session")
}

fn tok(cfg: &Config, bearer: &str) -> Token {
    cfg.authenticate(bearer).expect("token")
}

const NOW: u64 = 1_000;

fn make(cfg: &Config, store: &Store, who: &Token, path: &str, grantee: &str) -> vault::error::Result<String> {
    user_shares::create(cfg, store, who, path, grantee, Access::Read, NOW)
}

#[test]
fn owner_login_and_full_token_create() {
    let (dir, store, cfg) = fixture("ok");
    let id = make(&cfg, &store, &session(&cfg, "NICK"), "nick/plans/a.md", "ann").unwrap();
    assert!(id.starts_with("us_"));
    // folder and non-md file
    make(&cfg, &store, &tok(&cfg, NICK), "nick/plans", "Ann").unwrap();
    make(&cfg, &store, &tok(&cfg, NICK), "nick/pic.png", "ann").unwrap();
    let rows = UserShares::load(&dir).unwrap().shares;
    assert_eq!(rows.len(), 3);
    assert!(rows.iter().all(|r| r.owner == "nick" && r.grantee == "ann" && r.access == Access::Read));
}

#[test]
fn admin_refused() {
    let (dir, store, cfg) = fixture("admin");
    assert!(make(&cfg, &store, &session(&cfg, "sam"), "nick/plans/a.md", "ann").is_err());
    assert!(make(&cfg, &store, &tok(&cfg, SAM), "nick/plans/a.md", "ann").is_err());
    assert!(UserShares::load(&dir).unwrap().shares.is_empty());
}

#[test]
fn other_user_and_their_token_refused() {
    let (dir, store, cfg) = fixture("other");
    assert!(make(&cfg, &store, &session(&cfg, "ann"), "nick/plans/a.md", "ann").is_err());
    assert!(make(&cfg, &store, &tok(&cfg, ANN), "nick/plans/a.md", "sam").is_err());
    assert!(UserShares::load(&dir).unwrap().shares.is_empty());
}

#[test]
fn narrowed_token_that_does_not_cover_path_refused() {
    let (dir, store, cfg) = fixture("narrow");
    assert!(make(&cfg, &store, &tok(&cfg, NICK_NARROW), "nick/plans/a.md", "ann").is_err());
    assert!(make(&cfg, &store, &tok(&cfg, NICK_NARROW), "nick/plans", "ann").is_err());
    assert!(UserShares::load(&dir).unwrap().shares.is_empty());
    // the same token may share what it does cover
    make(&cfg, &store, &tok(&cfg, NICK_NARROW), "nick/other/o.md", "ann").unwrap();
}

#[test]
fn grantee_must_be_active_local_user_not_owner() {
    let (dir, store, cfg) = fixture("grantee");
    let nick = session(&cfg, "NICK");
    assert!(make(&cfg, &store, &nick, "nick/plans/a.md", "nobody").is_err());
    assert!(make(&cfg, &store, &nick, "nick/plans/a.md", "gone").is_err());
    assert!(make(&cfg, &store, &nick, "nick/plans/a.md", "nick").is_err());
    assert!(make(&cfg, &store, &nick, "nick/plans/a.md", "NICK").is_err());
    assert!(make(&cfg, &store, &nick, "nick/plans/a.md", "").is_err());
    assert!(UserShares::load(&dir).unwrap().shares.is_empty());
}

#[test]
fn nonexistent_or_foreign_path_refused() {
    let (dir, store, cfg) = fixture("path");
    let nick = session(&cfg, "NICK");
    assert!(make(&cfg, &store, &nick, "nick/missing.md", "ann").is_err());
    assert!(make(&cfg, &store, &nick, "nick/missing-folder", "ann").is_err());
    assert!(make(&cfg, &store, &nick, "nick/plans/../../ann/own.md", "sam").is_err());
    assert!(make(&cfg, &store, &nick, "ann/own.md", "sam").is_err());
    assert!(make(&cfg, &store, &nick, "projects/x.md", "ann").is_err());
    assert!(make(&cfg, &store, &nick, "", "ann").is_err());
    assert!(UserShares::load(&dir).unwrap().shares.is_empty());
}

#[test]
fn readwrite_is_allowed_for_the_owner() {
    let (_d, store, cfg) = fixture("rw");
    let id = user_shares::create(&cfg, &store, &session(&cfg, "NICK"), "nick/plans/a.md", "ann", Access::ReadWrite, NOW).unwrap();
    // a readwrite row is a different row from a read one of the same path
    let rd = user_shares::create(&cfg, &store, &session(&cfg, "NICK"), "nick/plans/a.md", "ann", Access::Read, NOW).unwrap();
    assert_ne!(id, rd);
}

#[test]
fn duplicate_is_idempotent_and_revoked_row_allows_new() {
    let (dir, store, cfg) = fixture("dup");
    let nick = session(&cfg, "NICK");
    let a = make(&cfg, &store, &nick, "nick/plans/a.md", "ann").unwrap();
    let b = make(&cfg, &store, &nick, "nick/plans/a.md", "ANN").unwrap();
    assert_eq!(a, b);
    assert_eq!(UserShares::load(&dir).unwrap().shares.len(), 1);
    user_shares::revoke(&store, &nick, &a, NOW + 1).unwrap();
    let c = user_shares::create(&cfg, &store, &nick, "nick/plans/a.md", "ann", Access::Read, NOW + 2).unwrap();
    assert_ne!(a, c);
}

#[test]
fn revoke_by_non_owner_refused_owner_works() {
    let (dir, store, cfg) = fixture("revoke");
    let nick = session(&cfg, "NICK");
    let id = make(&cfg, &store, &nick, "nick/plans/a.md", "ann").unwrap();
    assert!(user_shares::revoke(&store, &session(&cfg, "ann"), &id, NOW + 1).is_err(), "recipient");
    assert!(user_shares::revoke(&store, &session(&cfg, "sam"), &id, NOW + 1).is_err(), "admin");
    assert!(user_shares::revoke(&store, &tok(&cfg, ANN), &id, NOW + 1).is_err(), "other token");
    assert_eq!(UserShares::load(&dir).unwrap().shares[0].revoked_at, None);
    user_shares::revoke(&store, &tok(&cfg, NICK), &id, NOW + 2).unwrap();
    assert_eq!(UserShares::load(&dir).unwrap().shares[0].revoked_at, Some(NOW + 2));
    assert!(user_shares::revoke(&store, &nick, "us_nope", NOW + 3).is_err());
}

#[test]
fn narrowed_token_cannot_revoke_outside_its_scope() {
    let (_d, store, cfg) = fixture("revoke-narrow");
    let id = make(&cfg, &store, &session(&cfg, "NICK"), "nick/plans/a.md", "ann").unwrap();
    assert!(user_shares::revoke(&store, &tok(&cfg, NICK_NARROW), &id, NOW + 1).is_err());
}

#[test]
fn recipient_cannot_reshare() {
    let (dir, store, cfg) = fixture("reshare");
    make(&cfg, &store, &session(&cfg, "NICK"), "nick/plans/a.md", "ann").unwrap();
    let ann = session(&cfg, "ann");
    assert!(make(&cfg, &store, &ann, "nick/plans/a.md", "sam").is_err());
    assert!(make(&cfg, &store, &tok(&cfg, ANN), "nick/plans/a.md", "sam").is_err());
    assert_eq!(UserShares::load(&dir).unwrap().shares.len(), 1);
}

#[test]
fn list_mine_shows_only_own_rows() {
    let (_d, store, cfg) = fixture("list");
    let id = make(&cfg, &store, &session(&cfg, "NICK"), "nick/plans/a.md", "ann").unwrap();
    make(&cfg, &store, &session(&cfg, "ann"), "ann/own.md", "nick").unwrap();
    let mine = user_shares::list_mine(&store, &session(&cfg, "NICK")).unwrap();
    assert_eq!(mine.len(), 1);
    assert_eq!(mine[0].id, id);
    assert!(user_shares::list_mine(&store, &session(&cfg, "sam")).unwrap().is_empty());
}
