//! S15: the owner shares a path of their home with `name@host` of an active paired peer, without
//! any request from the other side. The row is a `PeerGrants` row with `granted_by = owner`.

use crate::common;

use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU32, Ordering},
};

use vault::{
    config::{sha256_hex, Access, Config},
    error::Kind,
    fed_share::{list_peer_shares, revoke_peer_share, share_with_peer_user},
    peer::{
        identity::Identity,
        ops::{effective_grants, peer_private, PeerGrants},
        registry::Registry,
    },
};

static N: AtomicU32 = AtomicU32::new(0);
const T0: u64 = 1_765_600_000;
const KID: &str = "kid@s1.example";

fn cfg(nick_status: &str) -> Config {
    let h = |s: &str| sha256_hex(s.as_bytes());
    Config::parse(&format!(
        r#"
[[users]]
name = "sam"
role = "admin"
[[users.grants]]
folder = ""
access = "readwrite"

[[users]]
name = "nick"
status = "{nick_status}"
[[users.grants]]
folder = "nick"
access = "readwrite"

[[users]]
name = "eve"
[[users.grants]]
folder = "eve"
access = "readwrite"

[[tokens]]
label = "nick-wide"
user = "nick"
sha256 = "{}"
grants = [{{ folder = "nick", access = "readwrite" }}]

[[tokens]]
label = "nick-narrow"
user = "nick"
sha256 = "{}"
grants = [{{ folder = "nick/other", access = "readwrite" }}]

[[tokens]]
label = "sam-all"
user = "sam"
sha256 = "{}"
grants = [{{ folder = "", access = "readwrite" }}]

[[tokens]]
label = "eve-all"
user = "eve"
sha256 = "{}"
grants = [{{ folder = "", access = "readwrite" }}]
"#,
        h("t-nick"),
        h("t-narrow"),
        h("t-sam"),
        h("t-eve"),
    ))
    .unwrap()
}

/// A data dir with `s1.example` active, `s2.example` pending, `s3.example` introduced,
/// `s4.example` revoked, and two notes in nick's home.
fn world(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("vault-fed-push-{}-{}-{name}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    let local = ["sam".to_string(), "nick".to_string(), "eve".to_string()];
    let mut reg = Registry::default();
    for h in ["s1.example", "s2.example", "s3.example", "s4.example"] {
        reg.add_pending(h, &Identity::generate().public_b64(), None, &local, T0).unwrap();
    }
    reg.approve("s1.example", "test", T0).unwrap();
    reg.approve("s4.example", "test", T0).unwrap();
    reg.revoke("s4.example").unwrap();
    reg.save(&d).unwrap();
    common::seed(&d, "nick/pub/a.md", "# a\n");
    common::seed(&d, "nick/other/b.md", "# b\n");
    common::seed(&d, "eve/e.md", "# e\n");
    d
}

fn rows(d: &PathBuf) -> usize {
    PeerGrants::load(d).unwrap().grants.len()
}

#[test]
fn paired_host_row_is_effective_and_opens_only_that_path() {
    let (d, c) = (world("ok"), cfg("active"));
    let nick = c.authenticate("t-nick").unwrap();
    let id = share_with_peer_user(&c, &d, &nick, "nick/pub", KID, Access::Read, None, T0).unwrap();
    let t = PeerGrants::load(&d).unwrap();
    let r = t.grants.iter().find(|g| g.id == id).unwrap();
    assert_eq!((r.grantee.as_str(), r.folder.as_str(), r.access), (KID, "nick/pub", Access::Read));
    assert_eq!(r.granted_by.as_deref(), Some("nick"));
    assert!(r.delegated && r.revoked_at.is_none());
    let eff = effective_grants(&c, t.active_for(KID, T0 + 1), false);
    assert_eq!(eff.len(), 1);
    assert_eq!(eff[0].id, id);
    assert_eq!(peer_private(&c, &eff).allow, vec!["nick/pub".to_string()]);
    // a single file works too
    let f = share_with_peer_user(&c, &d, &nick, "nick/pub/a.md", KID, Access::Read, Some(T0 + 50), T0).unwrap();
    assert_ne!(f, id);
    // a different grantee sees nothing
    assert!(effective_grants(&c, t.active_for("kid@s2.example", T0), false).is_empty());
}

#[test]
fn own_login_works_too() {
    let (d, c) = (world("login"), cfg("active"));
    let me = c.session_principal("nick").unwrap();
    share_with_peer_user(&c, &d, &me, "nick", KID, Access::Read, None, T0).unwrap();
    assert_eq!(rows(&d), 1);
}

#[test]
fn pending_and_revoked_hosts_are_refused() {
    let (d, c) = (world("hosts"), cfg("active"));
    let nick = c.authenticate("t-nick").unwrap();
    for g in ["kid@s2.example", "kid@s4.example"] {
        let e = share_with_peer_user(&c, &d, &nick, "nick/pub", g, Access::Read, None, T0).unwrap_err();
        assert_eq!(e.kind, Kind::Forbidden, "{g}");
    }
    for bad in ["kid", "@s1.example", "kid@", "Kid Z@s1.example", ""] {
        let e = share_with_peer_user(&c, &d, &nick, "nick/pub", bad, Access::Read, None, T0).unwrap_err();
        assert_eq!(e.kind, Kind::BadRequest, "{bad}");
    }
    assert_eq!(rows(&d), 0);
}

#[test]
fn admin_and_other_users_cannot_share_someone_elses_home() {
    let (d, c) = (world("others"), cfg("active"));
    for t in ["t-sam", "t-eve"] {
        let who = c.authenticate(t).unwrap();
        let e = share_with_peer_user(&c, &d, &who, "nick/pub", KID, Access::Read, None, T0).unwrap_err();
        assert_eq!(e.kind, Kind::Forbidden, "{t}");
    }
    let sam = c.session_principal("sam").unwrap();
    assert_eq!(share_with_peer_user(&c, &d, &sam, "nick/pub", KID, Access::Read, None, T0).unwrap_err().kind, Kind::Forbidden);
    // outside every home is nobody's to share
    assert_eq!(share_with_peer_user(&c, &d, &sam, "projects", KID, Access::Read, None, T0).unwrap_err().kind, Kind::Forbidden);
    assert_eq!(share_with_peer_user(&c, &d, &sam, "", KID, Access::Read, None, T0).unwrap_err().kind, Kind::Forbidden);
    assert_eq!(rows(&d), 0);
}

#[test]
fn token_must_cover_the_path() {
    let (d, c) = (world("token"), cfg("active"));
    let narrow = c.authenticate("t-narrow").unwrap();
    let e = share_with_peer_user(&c, &d, &narrow, "nick/pub", KID, Access::Read, None, T0).unwrap_err();
    assert_eq!(e.kind, Kind::Forbidden);
    assert_eq!(rows(&d), 0);
    // inside its own reach it works
    share_with_peer_user(&c, &d, &narrow, "nick/other", KID, Access::Read, None, T0).unwrap();
    assert_eq!(rows(&d), 1);
}

#[test]
fn readwrite_missing_path_and_past_expiry_are_refused() {
    let (d, c) = (world("shape"), cfg("active"));
    let nick = c.authenticate("t-nick").unwrap();
    assert_eq!(share_with_peer_user(&c, &d, &nick, "nick/nope", KID, Access::Read, None, T0).unwrap_err().kind, Kind::NotFound);
    assert_eq!(share_with_peer_user(&c, &d, &nick, "nick/../eve/e.md", KID, Access::Read, None, T0).unwrap_err().kind, Kind::BadRequest);
    assert_eq!(share_with_peer_user(&c, &d, &nick, "nick/pub", KID, Access::Read, Some(T0), T0).unwrap_err().kind, Kind::BadRequest);
    assert_eq!(rows(&d), 0);
}

#[test]
fn revoke_by_owner_only() {
    let (d, c) = (world("revoke"), cfg("active"));
    let nick = c.authenticate("t-nick").unwrap();
    let id = share_with_peer_user(&c, &d, &nick, "nick/pub", KID, Access::Read, None, T0).unwrap();
    for t in ["t-sam", "t-eve"] {
        let who = c.authenticate(t).unwrap();
        assert!(revoke_peer_share(&d, &who, &id, T0 + 5).is_err(), "{t}");
        assert!(list_peer_shares(&d, &who).unwrap().is_empty(), "{t}");
    }
    assert!(PeerGrants::load(&d).unwrap().grants[0].revoked_at.is_none());
    assert!(revoke_peer_share(&d, &nick, "pg_missing", T0 + 5).is_err());
    revoke_peer_share(&d, &nick, &id, T0 + 5).unwrap();
    let t = PeerGrants::load(&d).unwrap();
    assert!(effective_grants(&c, t.active_for(KID, T0 + 6), false).is_empty());
    // revoking again is fine and keeps the first time
    revoke_peer_share(&d, &nick, &id, T0 + 9).unwrap();
    assert_eq!(PeerGrants::load(&d).unwrap().grants[0].revoked_at, Some(T0 + 5));
}

#[test]
fn list_returns_only_the_owners_rows() {
    let (d, c) = (world("list"), cfg("active"));
    let nick = c.authenticate("t-nick").unwrap();
    let eve = c.authenticate("t-eve").unwrap();
    let a = share_with_peer_user(&c, &d, &nick, "nick/pub", KID, Access::Read, None, T0).unwrap();
    let b = share_with_peer_user(&c, &d, &eve, "eve", KID, Access::Read, None, T0).unwrap();
    // an admin grant row (no granted_by) is not a share of anyone
    let mut t = PeerGrants::load(&d).unwrap();
    t.add(KID, "projects", Access::Read, "sam", T0, None).unwrap();
    t.save(&d).unwrap();
    let ids = |u| list_peer_shares(&d, u).unwrap().into_iter().map(|g| g.id).collect::<Vec<_>>();
    assert_eq!(ids(&nick), vec![a]);
    assert_eq!(ids(&eve), vec![b]);
    assert!(ids(&c.authenticate("t-sam").unwrap()).is_empty());
}

#[test]
fn owner_disabled_kills_the_row() {
    let (d, c) = (world("disabled"), cfg("active"));
    let nick = c.authenticate("t-nick").unwrap();
    share_with_peer_user(&c, &d, &nick, "nick/pub", KID, Access::Read, None, T0).unwrap();
    let t = PeerGrants::load(&d).unwrap();
    assert_eq!(effective_grants(&c, t.active_for(KID, T0 + 1), false).len(), 1);
    assert!(effective_grants(&cfg("disabled"), t.active_for(KID, T0 + 1), false).is_empty());
}

#[test]
fn duplicate_is_idempotent() {
    let (d, c) = (world("dup"), cfg("active"));
    let nick = c.authenticate("t-nick").unwrap();
    let a = share_with_peer_user(&c, &d, &nick, "nick/pub", KID, Access::Read, None, T0).unwrap();
    let b = share_with_peer_user(&c, &d, &nick, "nick/pub/", KID, Access::Read, None, T0 + 3).unwrap();
    assert_eq!(a, b);
    assert_eq!(rows(&d), 1);
    // after a revoke a new share makes a new row
    revoke_peer_share(&d, &nick, &a, T0 + 4).unwrap();
    let n = share_with_peer_user(&c, &d, &nick, "nick/pub", KID, Access::Read, None, T0 + 5).unwrap();
    assert_ne!(n, a);
    assert_eq!(rows(&d), 2);
}
