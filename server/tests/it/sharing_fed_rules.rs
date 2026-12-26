//! S10 / D3: a peer row whose `granted_by` is the owner of the home its folder lies in needs no
//! `delegate` flag. Every other granter keeps the old delegate rule.

use vault::{
    config::{Access, Config},
    peer::ops::{effective_grants, peer_private, PeerGrant, PeerGrants},
};

const T0: u64 = 1_765_600_000;

fn cfg(nick_status: &str, sam_delegate: bool) -> Config {
    Config::parse(&format!(
        r#"
[[users]]
name = "sam"
role = "admin"
[[users.grants]]
folder = "projects"
access = "readwrite"
delegate = {sam_delegate}

[[users]]
name = "nick"
status = "{nick_status}"
[[users.grants]]
folder = "nick"
access = "readwrite"
"#
    ))
    .unwrap()
}

fn row(folder: &str, access: Access, by: &str) -> PeerGrant {
    let mut t = PeerGrants::default();
    t.add_delegated("kid@s1.example", folder, access, by, None, T0, None).unwrap().clone()
}

fn eff(c: &Config, rows: Vec<PeerGrant>) -> Vec<(String, Access)> {
    effective_grants(c, rows, false).into_iter().map(|g| (g.folder, g.access)).collect()
}

#[test]
fn owner_row_works_without_a_delegate_flag() {
    let c = cfg("active", false);
    // nick holds no delegate grant, yet his own home is his to share; case-insensitive owner
    assert_eq!(eff(&c, vec![row("nick/pub", Access::ReadWrite, "nick")]), vec![("nick/pub".to_string(), Access::ReadWrite)]);
    assert_eq!(eff(&c, vec![row("NICK/pub", Access::Read, "nick")]), vec![("NICK/pub".to_string(), Access::Read)]);
    // the whole home too, and the row's own access level is the cap
    assert_eq!(eff(&c, vec![row("nick", Access::Read, "nick")]), vec![("nick".to_string(), Access::Read)]);
    // the owner's own decision holds for an introduced peer too
    let out = effective_grants(&c, vec![row("nick/pub", Access::ReadWrite, "nick")], true);
    assert_eq!(out[0].access, Access::ReadWrite);
    // peer_private opens exactly that part of the home
    let rows = effective_grants(&c, vec![row("nick/pub", Access::Read, "nick")], false);
    let p = peer_private(&c, &rows);
    assert_eq!(p.allow, vec!["nick/pub".to_string()]);
}

#[test]
fn row_from_a_non_owner_is_still_refused() {
    let c = cfg("active", false);
    // sam is not nick's home owner and holds no delegate flag: the old rule drops the row
    assert!(eff(&c, vec![row("nick/pub", Access::Read, "sam")]).is_empty());
    assert!(eff(&c, vec![row("projects/x", Access::Read, "sam")]).is_empty());
    // nick granting outside his own home gets no owner exemption either
    assert!(eff(&c, vec![row("projects/x", Access::Read, "nick")]).is_empty());
    // peer_private never opens nick's home for a row from someone else
    let c2 = cfg("active", true);
    let rows = effective_grants(&c2, vec![row("nick/pub", Access::Read, "sam")], false);
    assert!(peer_private(&c2, &rows).allow.is_empty());
}

#[test]
fn non_owner_delegation_keeps_the_old_behavior() {
    let c = cfg("active", true);
    assert_eq!(eff(&c, vec![row("projects/x", Access::ReadWrite, "sam")]), vec![("projects/x".to_string(), Access::ReadWrite)]);
    // capped by what sam can delegate
    assert_eq!(eff(&c, vec![row("projects", Access::ReadWrite, "sam")]), vec![("projects".to_string(), Access::ReadWrite)]);
    let ro = Config::parse(&format!("{}", "[[users]]\nname = \"sam\"\nrole = \"admin\"\n[[users.grants]]\nfolder = \"projects\"\naccess = \"read\"\ndelegate = true\n")).unwrap();
    assert_eq!(eff(&ro, vec![row("projects/x", Access::ReadWrite, "sam")]), vec![("projects/x".to_string(), Access::Read)]);
}

#[test]
fn owner_row_dies_when_the_owner_is_disabled() {
    let r = row("nick/pub", Access::Read, "nick");
    assert_eq!(eff(&cfg("active", false), vec![r.clone()]).len(), 1);
    assert!(eff(&cfg("disabled", false), vec![r]).is_empty());
}

#[test]
fn owner_row_dies_when_revoked_or_expired() {
    let mut t = PeerGrants::default();
    let a = t.add_delegated("kid@s1.example", "nick/a", Access::Read, "nick", None, T0, None).unwrap().id.clone();
    let b = t.add_delegated("kid@s1.example", "nick/b", Access::Read, "nick", None, T0, Some(T0 + 100)).unwrap().id.clone();
    let c = cfg("active", false);
    let live = |t: &PeerGrants, now: u64| -> Vec<String> {
        effective_grants(&c, t.active_for("kid@s1.example", now), false).into_iter().map(|g| g.id).collect()
    };
    assert_eq!(live(&t, T0 + 10), vec![a.clone(), b.clone()]);
    // expired
    assert_eq!(live(&t, T0 + 100), vec![a.clone()]);
    // revoked
    t.revoke(&a, T0 + 200).unwrap();
    assert!(live(&t, T0 + 300).is_empty());
}
