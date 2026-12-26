//! S12: public links are made, listed and revoked by their owner; no expiry unless asked.
use crate::common;
use vault::config::{Access, Grant, Token};
use vault::share;

fn tok(label: &str, user: &str, folder: &str, access: Access) -> Token {
    Token {
        label: label.into(),
        user: user.into(),
        sha256: String::new(),
        grants: vec![Grant { folder: folder.into(), access }],
        private: Default::default(),
    }
}

fn setup(name: &str) -> vault::store::Store {
    let dir = common::setup(name);
    common::seed(&dir, "projects/a.md", "# a\n");
    common::seed(&dir, "projects/b.md", "# b\n");
    common::open(&dir).0
}

fn secret(v: &serde_json::Value) -> String {
    v["url"].as_str().unwrap().split("?share=").nth(1).unwrap().to_string()
}

#[test]
fn no_expiry_by_default() {
    let store = setup("sp_default");
    let alice = tok("a", "alice", "projects", Access::ReadWrite);
    let v = share::create(&store, &alice, "projects/a.md", None, false).unwrap();
    assert_eq!(v["never_expires"], true);
    assert!(v["expires_at"].is_null());
    let recs = share::load(store.data_dir()).unwrap();
    let far = u64::MAX / 2;
    assert!(share::find_active(&recs, &secret(&v), far).is_some(), "never-expiring link still active");
}

#[test]
fn explicit_expiry_honoured_and_expired_refused() {
    let store = setup("sp_expiry");
    let alice = tok("a", "alice", "projects", Access::ReadWrite);
    let v = share::create(&store, &alice, "projects/a.md", Some(2), false).unwrap();
    assert_eq!(v["never_expires"], false);
    assert!(v["expires_at"].is_string());
    let recs = share::load(store.data_dir()).unwrap();
    let now = vault::util::now_secs();
    assert!(share::find_active(&recs, &secret(&v), now).is_some());
    assert!(share::find_active(&recs, &secret(&v), now + 3 * 86_400).is_none(), "expired link refused");
}

#[test]
fn revoke_by_owner_works_and_link_is_refused() {
    let store = setup("sp_revoke");
    let alice = tok("a", "alice", "projects", Access::ReadWrite);
    let v = share::create(&store, &alice, "projects/a.md", None, false).unwrap();
    let id = v["id"].as_str().unwrap();
    share::revoke(&store, &alice, id).unwrap();
    let recs = share::load(store.data_dir()).unwrap();
    assert!(share::find_active(&recs, &secret(&v), vault::util::now_secs()).is_none());
}

#[test]
fn revoke_case_insensitive_but_narrowed_token_refused() {
    let store = setup("sp_revoke_gone");
    let alice = tok("a", "alice", "projects", Access::ReadWrite);
    let v = share::create(&store, &alice, "projects/a.md", None, false).unwrap();
    let id = v["id"].as_str().unwrap();
    // Same user, token narrowed to another path: neither revoke nor list reaches the link (SR6 #4).
    let gone = tok("a2", "Alice", "elsewhere", Access::ReadWrite);
    assert!(share::revoke(&store, &gone, id).is_err());
    assert!(share::list(&store, &gone).unwrap()["shares"].as_array().unwrap().is_empty());
    // Name in another case, full scope: allowed.
    let upper = tok("a3", "ALICE", "projects", Access::ReadWrite);
    share::revoke(&store, &upper, id).unwrap();
    let recs = share::load(store.data_dir()).unwrap();
    assert!(share::find_active(&recs, &secret(&v), vault::util::now_secs()).is_none());
}

#[test]
fn revoke_by_non_creator_admin_refused() {
    let store = setup("sp_admin");
    let alice = tok("a", "alice", "projects", Access::ReadWrite);
    let admin = tok("root", "root", "", Access::ReadWrite);
    let v = share::create(&store, &alice, "projects/a.md", None, false).unwrap();
    let id = v["id"].as_str().unwrap();
    assert!(share::revoke(&store, &admin, id).is_err());
    let recs = share::load(store.data_dir()).unwrap();
    assert!(share::find_active(&recs, &secret(&v), vault::util::now_secs()).is_some(), "still alive");
}

#[test]
fn list_shows_own_links_only() {
    let store = setup("sp_list");
    let alice = tok("a", "alice", "projects", Access::ReadWrite);
    let admin = tok("root", "root", "", Access::ReadWrite);
    let va = share::create(&store, &alice, "projects/a.md", None, false).unwrap();
    let vr = share::create(&store, &admin, "projects/b.md", None, false).unwrap();
    let la = share::list(&store, &alice).unwrap();
    let ids: Vec<&str> = la["shares"].as_array().unwrap().iter().map(|r| r["id"].as_str().unwrap()).collect();
    assert_eq!(ids, vec![va["id"].as_str().unwrap()]);
    let lr = share::list(&store, &admin).unwrap();
    let ids: Vec<&str> = lr["shares"].as_array().unwrap().iter().map(|r| r["id"].as_str().unwrap()).collect();
    assert_eq!(ids, vec![vr["id"].as_str().unwrap()]);
}
