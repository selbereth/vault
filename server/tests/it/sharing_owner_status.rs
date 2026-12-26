//! A public share link works only while its creator is an active user (docs/SHARING.md).
use vault::config::{sha256_hex, Config};
use vault::share::{principal, ShareRecord};

fn cfg(quinn_block: &str) -> Config {
    Config::parse(&format!(
        r#"
[[users]]
name = "morgan"
role = "admin"
[[users.grants]]
folder = ""
access = "readwrite"
{quinn_block}
"#
    ))
    .unwrap()
}

const QUINN_ACTIVE: &str = "[[users]]\nname = \"quinn\"\n[[users.grants]]\nfolder = \"quinn\"\naccess = \"readwrite\"\n";
const QUINN_DISABLED: &str = "[[users]]\nname = \"quinn\"\nstatus = \"disabled\"\n[[users.grants]]\nfolder = \"quinn\"\naccess = \"readwrite\"\n";

fn link() -> ShareRecord {
    ShareRecord {
        id: "shl_test".into(),
        secret_sha256: sha256_hex(b"shl_test_secret"),
        target: "quinn/secret.md".into(),
        kind: "file".into(),
        created_by: "quinn".into(),
        created_via_token: String::new(),
        created_at: 1,
        expires_at: 0,
        never_expires: true,
        revoked_at: None,
    }
}

#[test]
fn disabled_owner_kills_links() {
    assert!(principal(&link(), &cfg(QUINN_ACTIVE)).is_some(), "link of an active owner works");
    assert!(principal(&link(), &cfg(QUINN_DISABLED)).is_none(), "link of a disabled owner must be dead");
}

#[test]
fn deleted_owner_kills_links() {
    assert!(principal(&link(), &cfg("")).is_none());
}

#[test]
fn reenabled_owner_revives_links() {
    assert!(principal(&link(), &cfg(QUINN_DISABLED)).is_none());
    assert!(principal(&link(), &cfg(QUINN_ACTIVE)).is_some());
}
