//! S23: every kind of share (local rows, federated owner rows, public links) stops working at use
//! time when the owner is disabled, deleted or no longer holds access to the shared path, and
//! works again when the owner comes back. Rows are never deleted by any of this.
use crate::common;

use std::fs;

use common::{seed, test_root};
use vault::config::{sha256_hex, Access, Config, Token};
use vault::peer::ops::{effective_grants, peer_private, PeerGrant, PeerGrants};
use vault::share::{find_active, principal, ShareRecord};
use vault::store::Store;
use vault::user_share_ops::shared_with_me;
use vault::user_shares::{self, UserShares};

const NOW: u64 = 1_000;
const T0: u64 = 1_765_600_000;

const QUINN_OK: &str = "[[users]]\nname = \"quinn\"\ngrants = [{ folder = \"quinn\", access = \"readwrite\" }]\n";
const QUINN_DISABLED: &str = "[[users]]\nname = \"quinn\"\nstatus = \"disabled\"\ngrants = [{ folder = \"quinn\", access = \"readwrite\" }]\n";
const QUINN_DELETED: &str = "";
const QUINN_CUT: &str = "[[users]]\nname = \"quinn\"\ngrants = [{ folder = \"quinn/other\", access = \"readwrite\" }]\n";
const QUINN_NO_GRANTS: &str = "[[users]]\nname = \"quinn\"\ngrants = []\n";

fn cfg(quinn: &str, ann_status: &str) -> Config {
    Config::parse(&format!(
        r#"
[[users]]
name = "morgan"
role = "admin"
grants = [{{ folder = "", access = "readwrite" }}]

{quinn}
[[users]]
name = "ann"
{ann_status}
grants = [{{ folder = "ann", access = "readwrite" }}]
"#
    ))
    .unwrap()
}

fn fixture(name: &str) -> (std::path::PathBuf, Store) {
    let dir = test_root().join(format!("sog-{name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("notes")).unwrap();
    fs::write(dir.join("vault.toml"), "").unwrap();
    seed(&dir, "quinn/plans/a.md", "plan a\n");
    seed(&dir, "ann/own.md", "ann\n");
    (dir.clone(), Store::open(&dir).unwrap())
}

fn add_local(dir: &std::path::Path) -> String {
    let mut t = UserShares::load(dir).unwrap();
    let id = t.add("quinn", "quinn/plans", "ann", Access::Read, 10).unwrap();
    t.save(dir).unwrap();
    id
}

/// Ann's recipient principal under `c`, and whether the shared path reads / is listed.
fn local_state(c: &Config, store: &Store, dir: &std::path::Path) -> (bool, bool) {
    let a = store.with_shares(c, &c.session_principal("ann").unwrap(), NOW).expect("with_shares");
    let reads = store.read(&a, "quinn/plans/a.md").is_ok();
    let caller: Token = c.session_principal("ann").unwrap();
    let listed = shared_with_me(c, store, dir, &caller, NOW).unwrap()["shared"].as_array().unwrap().len() == 1;
    assert_eq!(reads, !user_shares::active_paths_for(c, store, "ann", NOW).is_empty());
    (reads, listed)
}

// ---- local rows --------------------------------------------------------------------------------

#[test]
fn local_owner_disabled_dead_and_reenabled_works() {
    let (dir, store) = fixture("local-dis");
    add_local(&dir);
    assert_eq!(local_state(&cfg(QUINN_OK, ""), &store, &dir), (true, true));
    assert_eq!(local_state(&cfg(QUINN_DISABLED, ""), &store, &dir), (false, false));
    assert_eq!(local_state(&cfg(QUINN_OK, ""), &store, &dir), (true, true), "re-enabled works again");
    assert_eq!(UserShares::load(&dir).unwrap().shares.len(), 1, "row kept");
}

#[test]
fn local_owner_deleted_dead() {
    let (dir, store) = fixture("local-del");
    add_local(&dir);
    assert_eq!(local_state(&cfg(QUINN_DELETED, ""), &store, &dir), (false, false));
    assert_eq!(UserShares::load(&dir).unwrap().shares.len(), 1, "row kept");
}

#[test]
fn local_owner_grants_no_longer_cover_path_dead() {
    let (dir, store) = fixture("local-cut");
    add_local(&dir);
    assert_eq!(local_state(&cfg(QUINN_CUT, ""), &store, &dir), (false, false));
    assert_eq!(local_state(&cfg(QUINN_NO_GRANTS, ""), &store, &dir), (false, false));
    assert_eq!(local_state(&cfg(QUINN_OK, ""), &store, &dir), (true, true));
}

#[test]
fn local_grantee_disabled_dead() {
    let (dir, store) = fixture("local-grantee");
    add_local(&dir);
    let c = cfg(QUINN_OK, "status = \"disabled\"");
    // a disabled user has no session principal; nothing may be listed or read for them
    assert!(c.session_principal("ann").is_none() || !c.user("ann").unwrap().is_active());
    assert!(!c.user("ann").unwrap().is_active());
    if let Some(p) = c.session_principal("ann") {
        let a = store.with_shares(&c, &p, NOW);
        assert!(a.map(|a| store.read(&a, "quinn/plans/a.md").is_err()).unwrap_or(true));
    }
    assert_eq!(UserShares::load(&dir).unwrap().shares.len(), 1);
}

#[test]
fn local_revoked_row_dead() {
    let (dir, store) = fixture("local-rev");
    let id = add_local(&dir);
    let c = cfg(QUINN_OK, "");
    assert_eq!(local_state(&c, &store, &dir), (true, true));
    let mut t = UserShares::load(&dir).unwrap();
    assert!(t.revoke(&id, "quinn", 500));
    t.save(&dir).unwrap();
    assert_eq!(local_state(&c, &store, &dir), (false, false));
}

// ---- federated rows ----------------------------------------------------------------------------

fn fed_row(folder: &str) -> PeerGrant {
    let mut t = PeerGrants::default();
    t.add_delegated("kid@s1.example", folder, Access::Read, "quinn", None, T0, None).unwrap().clone()
}

/// (effective rows, opened private paths)
fn fed_state(c: &Config, rows: Vec<PeerGrant>) -> (usize, usize) {
    let eff = effective_grants(c, rows, false);
    let allow = peer_private(c, &eff).allow.len();
    (eff.len(), allow)
}

#[test]
fn fed_owner_disabled_dead_and_reenabled_works() {
    let r = fed_row("quinn/plans");
    assert_eq!(fed_state(&cfg(QUINN_OK, ""), vec![r.clone()]), (1, 1));
    assert_eq!(fed_state(&cfg(QUINN_DISABLED, ""), vec![r.clone()]), (0, 0));
    assert_eq!(fed_state(&cfg(QUINN_OK, ""), vec![r]), (1, 1));
}

#[test]
fn fed_owner_deleted_dead() {
    assert_eq!(fed_state(&cfg(QUINN_DELETED, ""), vec![fed_row("quinn/plans")]), (0, 0));
}

#[test]
fn fed_owner_grants_no_longer_cover_path_dead() {
    let r = fed_row("quinn/plans");
    assert_eq!(fed_state(&cfg(QUINN_CUT, ""), vec![r.clone()]), (0, 0));
    assert_eq!(fed_state(&cfg(QUINN_NO_GRANTS, ""), vec![r.clone()]), (0, 0));
    assert_eq!(fed_state(&cfg(QUINN_OK, ""), vec![r]), (1, 1));
}

#[test]
fn fed_revoked_row_dead() {
    let dir = test_root().join("sog-fed-rev");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let mut t = PeerGrants::default();
    let id = t.add_delegated("kid@s1.example", "quinn/plans", Access::Read, "quinn", None, T0, None).unwrap().id.clone();
    assert_eq!(t.active_for("kid@s1.example", T0 + 1).len(), 1);
    t.revoke(&id, T0 + 5).unwrap();
    assert!(t.active_for("kid@s1.example", T0 + 10).is_empty());
    let c = cfg(QUINN_OK, "");
    assert_eq!(fed_state(&c, t.active_for("kid@s1.example", T0 + 10)), (0, 0));
}

// ---- public links ------------------------------------------------------------------------------

fn link() -> ShareRecord {
    ShareRecord {
        id: "shl_test".into(),
        secret_sha256: sha256_hex(b"shl_test_secret"),
        target: "quinn/plans".into(),
        kind: "folder".into(),
        created_by: "quinn".into(),
        created_via_token: String::new(),
        created_at: 1,
        expires_at: 0,
        never_expires: true,
        revoked_at: None,
    }
}

#[test]
fn public_owner_disabled_dead_and_reenabled_works() {
    assert!(principal(&link(), &cfg(QUINN_OK, "")).is_some());
    assert!(principal(&link(), &cfg(QUINN_DISABLED, "")).is_none());
    assert!(principal(&link(), &cfg(QUINN_OK, "")).is_some());
}

#[test]
fn public_owner_deleted_dead() {
    assert!(principal(&link(), &cfg(QUINN_DELETED, "")).is_none());
}

#[test]
fn public_owner_grants_no_longer_cover_path_dead() {
    assert!(principal(&link(), &cfg(QUINN_CUT, "")).is_none());
    assert!(principal(&link(), &cfg(QUINN_NO_GRANTS, "")).is_none());
}

#[test]
fn public_revoked_link_dead() {
    let mut l = link();
    let all = vec![l.clone()];
    assert!(find_active(&all, "shl_test_secret", 100).is_some());
    l.revoked_at = Some(50);
    assert!(find_active(&[l], "shl_test_secret", 100).is_none());
}

// (e) a peer grantee cannot be disabled this way: skipped.
