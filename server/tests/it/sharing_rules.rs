//! S7: policy for owner-made local shares (`user_shares::create`, `revoke`, `list_mine`).
use crate::common;

use std::fs;

use common::{seed, test_root};
use vault::config::{hash_token, Access, Config, Token};
use vault::store::Store;
use vault::user_shares::{self, UserShares};

const MORGAN: &str = "morgan-root-token-sharing-rules-0001";
const QUINN: &str = "quinn-full-token-sharing-rules-0001";
const QUINN_NARROW: &str = "quinn-narrow-token-sharing-rules-0001";
const ANN: &str = "ann-own-token-sharing-rules-0001";

fn fixture(name: &str) -> (std::path::PathBuf, Store, Config) {
    let dir = test_root().join(format!("sr-{name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("notes")).unwrap();
    let cfg = format!(
        r#"
[[users]]
name = "morgan"
role = "admin"
grants = [{{ folder = "", access = "readwrite" }}]

[[users]]
name = "QUINN"
grants = [{{ folder = "quinn", access = "readwrite" }}]

[[users]]
name = "ann"
grants = [{{ folder = "ann", access = "readwrite" }}]

[[users]]
name = "gone"
status = "disabled"
grants = [{{ folder = "gone", access = "readwrite" }}]

[[tokens]]
label = "morgan-root"
user = "morgan"
sha256 = "{s}"
grants = [{{ folder = "", access = "readwrite" }}]

[[tokens]]
label = "quinn-full"
user = "QUINN"
sha256 = "{n}"
grants = [{{ folder = "quinn", access = "readwrite" }}]

[[tokens]]
label = "quinn-narrow"
user = "QUINN"
sha256 = "{nn}"
grants = [{{ folder = "quinn/other", access = "readwrite" }}]

[[tokens]]
label = "ann-own"
user = "ann"
sha256 = "{a}"
grants = [{{ folder = "ann", access = "readwrite" }}]
"#,
        s = hash_token(MORGAN),
        n = hash_token(QUINN),
        nn = hash_token(QUINN_NARROW),
        a = hash_token(ANN),
    );
    fs::write(dir.join("vault.toml"), cfg).unwrap();
    seed(&dir, "quinn/plans/a.md", "plan a\n");
    seed(&dir, "quinn/pic.png", "not really a png");
    seed(&dir, "quinn/other/o.md", "other\n");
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
    let id = make(&cfg, &store, &session(&cfg, "QUINN"), "quinn/plans/a.md", "ann").unwrap();
    assert!(id.starts_with("us_"));
    // folder and non-md file
    make(&cfg, &store, &tok(&cfg, QUINN), "quinn/plans", "Ann").unwrap();
    make(&cfg, &store, &tok(&cfg, QUINN), "quinn/pic.png", "ann").unwrap();
    let rows = UserShares::load(&dir).unwrap().shares;
    assert_eq!(rows.len(), 3);
    assert!(rows.iter().all(|r| r.owner == "quinn" && r.grantee == "ann" && r.access == Access::Read));
}

#[test]
fn admin_refused() {
    let (dir, store, cfg) = fixture("admin");
    assert!(make(&cfg, &store, &session(&cfg, "morgan"), "quinn/plans/a.md", "ann").is_err());
    assert!(make(&cfg, &store, &tok(&cfg, MORGAN), "quinn/plans/a.md", "ann").is_err());
    assert!(UserShares::load(&dir).unwrap().shares.is_empty());
}

#[test]
fn other_user_and_their_token_refused() {
    let (dir, store, cfg) = fixture("other");
    assert!(make(&cfg, &store, &session(&cfg, "ann"), "quinn/plans/a.md", "ann").is_err());
    assert!(make(&cfg, &store, &tok(&cfg, ANN), "quinn/plans/a.md", "morgan").is_err());
    assert!(UserShares::load(&dir).unwrap().shares.is_empty());
}

#[test]
fn narrowed_token_that_does_not_cover_path_refused() {
    let (dir, store, cfg) = fixture("narrow");
    assert!(make(&cfg, &store, &tok(&cfg, QUINN_NARROW), "quinn/plans/a.md", "ann").is_err());
    assert!(make(&cfg, &store, &tok(&cfg, QUINN_NARROW), "quinn/plans", "ann").is_err());
    assert!(UserShares::load(&dir).unwrap().shares.is_empty());
    // the same token may share what it does cover
    make(&cfg, &store, &tok(&cfg, QUINN_NARROW), "quinn/other/o.md", "ann").unwrap();
}

#[test]
fn grantee_must_be_active_local_user_not_owner() {
    let (dir, store, cfg) = fixture("grantee");
    let quinn = session(&cfg, "QUINN");
    assert!(make(&cfg, &store, &quinn, "quinn/plans/a.md", "nobody").is_err());
    assert!(make(&cfg, &store, &quinn, "quinn/plans/a.md", "gone").is_err());
    assert!(make(&cfg, &store, &quinn, "quinn/plans/a.md", "quinn").is_err());
    assert!(make(&cfg, &store, &quinn, "quinn/plans/a.md", "QUINN").is_err());
    assert!(make(&cfg, &store, &quinn, "quinn/plans/a.md", "").is_err());
    assert!(UserShares::load(&dir).unwrap().shares.is_empty());
}

#[test]
fn nonexistent_or_foreign_path_refused() {
    let (dir, store, cfg) = fixture("path");
    let quinn = session(&cfg, "QUINN");
    assert!(make(&cfg, &store, &quinn, "quinn/missing.md", "ann").is_err());
    assert!(make(&cfg, &store, &quinn, "quinn/missing-folder", "ann").is_err());
    assert!(make(&cfg, &store, &quinn, "quinn/plans/../../ann/own.md", "morgan").is_err());
    assert!(make(&cfg, &store, &quinn, "ann/own.md", "morgan").is_err());
    assert!(make(&cfg, &store, &quinn, "projects/x.md", "ann").is_err());
    assert!(make(&cfg, &store, &quinn, "", "ann").is_err());
    assert!(UserShares::load(&dir).unwrap().shares.is_empty());
}

#[test]
fn readwrite_is_allowed_for_the_owner() {
    let (_d, store, cfg) = fixture("rw");
    let id = user_shares::create(&cfg, &store, &session(&cfg, "QUINN"), "quinn/plans/a.md", "ann", Access::ReadWrite, NOW).unwrap();
    // a readwrite row is a different row from a read one of the same path
    let rd = user_shares::create(&cfg, &store, &session(&cfg, "QUINN"), "quinn/plans/a.md", "ann", Access::Read, NOW).unwrap();
    assert_ne!(id, rd);
}

#[test]
fn duplicate_is_idempotent_and_revoked_row_allows_new() {
    let (dir, store, cfg) = fixture("dup");
    let quinn = session(&cfg, "QUINN");
    let a = make(&cfg, &store, &quinn, "quinn/plans/a.md", "ann").unwrap();
    let b = make(&cfg, &store, &quinn, "quinn/plans/a.md", "ANN").unwrap();
    assert_eq!(a, b);
    assert_eq!(UserShares::load(&dir).unwrap().shares.len(), 1);
    user_shares::revoke(&store, &quinn, &a, NOW + 1).unwrap();
    let c = user_shares::create(&cfg, &store, &quinn, "quinn/plans/a.md", "ann", Access::Read, NOW + 2).unwrap();
    assert_ne!(a, c);
}

#[test]
fn revoke_by_non_owner_refused_owner_works() {
    let (dir, store, cfg) = fixture("revoke");
    let quinn = session(&cfg, "QUINN");
    let id = make(&cfg, &store, &quinn, "quinn/plans/a.md", "ann").unwrap();
    assert!(user_shares::revoke(&store, &session(&cfg, "ann"), &id, NOW + 1).is_err(), "recipient");
    assert!(user_shares::revoke(&store, &session(&cfg, "morgan"), &id, NOW + 1).is_err(), "admin");
    assert!(user_shares::revoke(&store, &tok(&cfg, ANN), &id, NOW + 1).is_err(), "other token");
    assert_eq!(UserShares::load(&dir).unwrap().shares[0].revoked_at, None);
    user_shares::revoke(&store, &tok(&cfg, QUINN), &id, NOW + 2).unwrap();
    assert_eq!(UserShares::load(&dir).unwrap().shares[0].revoked_at, Some(NOW + 2));
    assert!(user_shares::revoke(&store, &quinn, "us_nope", NOW + 3).is_err());
}

#[test]
fn narrowed_token_cannot_revoke_outside_its_scope() {
    let (_d, store, cfg) = fixture("revoke-narrow");
    let id = make(&cfg, &store, &session(&cfg, "QUINN"), "quinn/plans/a.md", "ann").unwrap();
    assert!(user_shares::revoke(&store, &tok(&cfg, QUINN_NARROW), &id, NOW + 1).is_err());
}

#[test]
fn recipient_cannot_reshare() {
    let (dir, store, cfg) = fixture("reshare");
    make(&cfg, &store, &session(&cfg, "QUINN"), "quinn/plans/a.md", "ann").unwrap();
    let ann = session(&cfg, "ann");
    assert!(make(&cfg, &store, &ann, "quinn/plans/a.md", "morgan").is_err());
    assert!(make(&cfg, &store, &tok(&cfg, ANN), "quinn/plans/a.md", "morgan").is_err());
    assert_eq!(UserShares::load(&dir).unwrap().shares.len(), 1);
}

#[test]
fn list_mine_shows_only_own_rows() {
    let (_d, store, cfg) = fixture("list");
    let id = make(&cfg, &store, &session(&cfg, "QUINN"), "quinn/plans/a.md", "ann").unwrap();
    make(&cfg, &store, &session(&cfg, "ann"), "ann/own.md", "quinn").unwrap();
    let mine = user_shares::list_mine(&store, &session(&cfg, "QUINN")).unwrap();
    assert_eq!(mine.len(), 1);
    assert_eq!(mine[0].id, id);
    assert!(user_shares::list_mine(&store, &session(&cfg, "morgan")).unwrap().is_empty());
}
