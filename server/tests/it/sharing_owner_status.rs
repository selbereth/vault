//! A public share link works only while its creator is an active user (docs/SHARING.md).
use vault::config::{sha256_hex, Config};
use vault::share::{principal, ShareRecord};

fn cfg(nick_block: &str) -> Config {
    Config::parse(&format!(
        r#"
[[users]]
name = "sam"
role = "admin"
[[users.grants]]
folder = ""
access = "readwrite"
{nick_block}
"#
    ))
    .unwrap()
}

const NICK_ACTIVE: &str = "[[users]]\nname = \"nick\"\n[[users.grants]]\nfolder = \"nick\"\naccess = \"readwrite\"\n";
const NICK_DISABLED: &str = "[[users]]\nname = \"nick\"\nstatus = \"disabled\"\n[[users.grants]]\nfolder = \"nick\"\naccess = \"readwrite\"\n";

fn link() -> ShareRecord {
    ShareRecord {
        id: "shl_test".into(),
        secret_sha256: sha256_hex(b"shl_test_secret"),
        target: "nick/secret.md".into(),
        kind: "file".into(),
        created_by: "nick".into(),
        created_via_token: String::new(),
        created_at: 1,
        expires_at: 0,
        never_expires: true,
        revoked_at: None,
    }
}

#[test]
fn disabled_owner_kills_links() {
    assert!(principal(&link(), &cfg(NICK_ACTIVE)).is_some(), "link of an active owner works");
    assert!(principal(&link(), &cfg(NICK_DISABLED)).is_none(), "link of a disabled owner must be dead");
}

#[test]
fn deleted_owner_kills_links() {
    assert!(principal(&link(), &cfg("")).is_none());
}

#[test]
fn reenabled_owner_revives_links() {
    assert!(principal(&link(), &cfg(NICK_DISABLED)).is_none());
    assert!(principal(&link(), &cfg(NICK_ACTIVE)).is_some());
}
