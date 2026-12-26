//! Security review fixes F1-F5 for the sharing feature (docs/SHARING.md).
use crate::common;

use std::{fs, path::PathBuf};

use common::{seed, test_root};
use vault::{
    config::{hash_token, Access, AuditReads, Config, Private, Token},
    error::Kind,
    fed_share::{check_share, list_peer_shares, revoke_peer_share},
    peer::{
        identity::Identity,
        ops::{effective_grants, PeerGrants},
        registry::Registry,
    },
    store::Store,
    user_share_ops, user_shares,
};

const T0: u64 = 1_765_600_000;

/// What the recipient's accept writes: the owner rules (`check_share`), then the row. There is no
/// push path, so tests use this to stand in for an accepted offer.
#[allow(clippy::too_many_arguments)]
fn accepted_peer_share(c: &Config, d: &std::path::Path, me: &Token, path: &str, grantee: &str, access: Access, expires_at: Option<u64>, now: u64) -> vault::error::Result<String> {
    let (owner, folder) = check_share(c, d, me, path, grantee, access, expires_at, now)?;
    let mut table = PeerGrants::load(d)?;
    let id = table.add_delegated(grantee, &folder, access, &owner, None, now, expires_at)?.id.clone();
    table.save(d)?;
    Ok(id)
}

const KID: &str = "kid@s1.example";

fn cfg_text() -> String {
    format!(
        r#"
[[users]]
name = "nick"
grants = [{{ folder = "nick", access = "readwrite" }}]

[[users]]
name = "ann"
grants = [{{ folder = "ann", access = "readwrite" }}]

[[tokens]]
label = "nick-full"
user = "nick"
sha256 = "{f}"
grants = [{{ folder = "nick", access = "readwrite" }}]

[[tokens]]
label = "nick-ro"
user = "nick"
sha256 = "{ro}"
grants = [{{ folder = "nick", access = "read" }}]

[[tokens]]
label = "nick-narrow"
user = "nick"
sha256 = "{nn}"
grants = [{{ folder = "nick/other", access = "readwrite" }}]

[[tokens]]
label = "ann-full"
user = "ann"
sha256 = "{af}"
grants = [{{ folder = "ann", access = "readwrite" }}]

[[tokens]]
label = "ann-narrow"
user = "ann"
sha256 = "{an}"
grants = [{{ folder = "ann/x", access = "readwrite" }}]
"#,
        f = hash_token("t-nick"),
        ro = hash_token("t-ro"),
        nn = hash_token("t-narrow"),
        af = hash_token("t-ann"),
        an = hash_token("t-ann-narrow"),
    )
}

fn world(name: &str) -> (PathBuf, Store, Config) {
    let dir = test_root().join(format!("srf-{name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("notes")).unwrap();
    fs::write(dir.join("vault.toml"), cfg_text()).unwrap();
    seed(&dir, "nick/pub/a.md", "# a\n");
    seed(&dir, "nick/other/b.md", "# b\n");
    seed(&dir, "ann/own.md", "ann\n");
    let local = ["nick".to_string(), "ann".to_string()];
    let mut reg = Registry::default();
    reg.add_pending("s1.example", &Identity::generate().public_b64(), None, &local, T0).unwrap();
    reg.approve("s1.example", "test", T0).unwrap();
    reg.save(&dir).unwrap();
    let store = Store::open(&dir).unwrap();
    let c = Config::load(&dir.join("vault.toml")).unwrap();
    (dir, store, c)
}

// ---- F1
#[test]
fn f1_read_only_token_cannot_share_locally_or_federated() {
    let (d, store, c) = world("f1");
    let ro = c.authenticate("t-ro").unwrap();
    let e = user_shares::create(&c, &store, &ro, "nick/pub", "ann", Access::Read, T0).unwrap_err();
    assert_eq!(e.kind, Kind::Forbidden);
    let e = accepted_peer_share(&c, &d, &ro, "nick/pub", KID, Access::Read, None, T0).unwrap_err();
    assert_eq!(e.kind, Kind::Forbidden);
    assert!(PeerGrants::load(&d).unwrap().grants.is_empty());
    assert!(user_shares::UserShares::load(&d).unwrap().shares.is_empty());
    // the readwrite token still can
    let full = c.authenticate("t-nick").unwrap();
    user_shares::create(&c, &store, &full, "nick/pub", "ann", Access::Read, T0).unwrap();
    accepted_peer_share(&c, &d, &full, "nick/pub", KID, Access::Read, None, T0).unwrap();
}

// ---- F2
#[test]
fn f2_owner_row_is_capped_at_owner_current_access() {
    let rw = Config::parse("[[users]]\nname = \"nick\"\ngrants = [{ folder = \"nick\", access = \"readwrite\" }]\n").unwrap();
    let ro = Config::parse("[[users]]\nname = \"nick\"\ngrants = [{ folder = \"nick\", access = \"read\" }]\n").unwrap();
    let mut t = PeerGrants::default();
    let row = t.add_delegated(KID, "nick/pub", Access::ReadWrite, "nick", None, T0, None).unwrap().clone();
    assert_eq!(effective_grants(&rw, vec![row.clone()], false)[0].access, Access::ReadWrite);
    let out = effective_grants(&ro, vec![row], false);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].access, Access::Read);
}

// ---- F3
#[test]
fn f3_redact_normalizes_paths() {
    let (_d, _s, c) = world("f3");
    let p = Private::all_homes(&c);
    for raw in ["./nick/Secret title.md", "//nick/Secret title.md", "nick/./Secret title.md", "@nick/Secret title.md", "NICK/Secret title.md"] {
        let r = p.redact(raw);
        assert!(r.ends_with("/(private)") && !r.contains("Secret"), "{raw} -> {r}");
    }
    assert_eq!(p.redact("@nick/Secret title.md"), "nick/(private)");
    assert_eq!(p.redact("./nick/Title.md"), "nick/(private)");
    assert_eq!(p.redact("projects/x.md"), "projects/x.md");
}

#[test]
fn f3_api_audit_hides_mount_path_titles() {
    let (d, _s, c) = world("f3b");
    let ann = c.session_principal("ann").unwrap();
    let a: vault::api::Args = serde_json::from_value(serde_json::json!({ "path": "@nick/Secret title.md", "content": "x" })).unwrap();
    let res: vault::Result<serde_json::Value> = Ok(serde_json::json!({}));
    vault::api::audit(&d, &ann, "session", "write", &a, &res, "127.0.0.1", AuditReads::Off);
    vault::audit::flush(&d);
    let text = fs::read_to_string(d.join("audit.log")).unwrap_or_default();
    assert!(!text.contains("Secret"), "{text}");
    assert!(text.contains("nick/(private)"), "{text}");
}

// ---- F4
#[test]
fn f4_shared_with_me_applies_token_rule_and_fails_closed() {
    let (d, store, c) = world("f4");
    let nick = c.authenticate("t-nick").unwrap();
    user_shares::create(&c, &store, &nick, "nick/pub", "ann", Access::Read, T0).unwrap();
    let n = |t: &Token| user_share_ops::shared_with_me(&c, &store, &d, t, T0 + 1).unwrap()["shared"].as_array().unwrap().len();
    assert_eq!(n(&c.session_principal("ann").unwrap()), 1);
    assert_eq!(n(&c.authenticate("t-ann").unwrap()), 1);
    // narrowed token cannot read the share, so lists nothing
    assert_eq!(n(&c.authenticate("t-ann-narrow").unwrap()), 0);
    // unknown label: no shares, and with_shares leaves the principal unchanged
    let mut weird = c.session_principal("ann").unwrap();
    weird.label = "mystery".into();
    assert_eq!(n(&weird), 0);
    let w = store.with_shares(&c, &weird, T0 + 1).unwrap();
    assert_eq!(w.grants.len(), weird.grants.len());
    assert!(w.private.blocks("nick/pub/a.md"));
    // session and full token do get it
    let s = store.with_shares(&c, &c.session_principal("ann").unwrap(), T0 + 1).unwrap();
    assert!(!s.private.blocks("nick/pub/a.md"));
}

// ---- F5
#[test]
fn f5_narrow_token_cannot_list_or_revoke_fed_shares_outside_scope() {
    let (d, _s, c) = world("f5");
    let nick = c.authenticate("t-nick").unwrap();
    let id = accepted_peer_share(&c, &d, &nick, "nick/pub", KID, Access::Read, None, T0).unwrap();
    let narrow = c.authenticate("t-narrow").unwrap();
    assert!(list_peer_shares(&d, &narrow).unwrap().is_empty());
    assert!(revoke_peer_share(&d, &narrow, &id, T0 + 1).is_err());
    assert!(PeerGrants::load(&d).unwrap().grants[0].revoked_at.is_none());
    assert_eq!(list_peer_shares(&d, &nick).unwrap().len(), 1);
    revoke_peer_share(&d, &nick, &id, T0 + 2).unwrap();
}
