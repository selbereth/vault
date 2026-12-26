//! Config-level private-home refusals stay as they are (SHARING-PLAN D2, S11), and a
//! user-shares.toml in the data dir does not affect loading the config.

use crate::common;

use std::fs;

use common::test_root;
use vault::config::{Access, Config, Grant};

const BASE: &str = r#"
[[users]]
name = "morgan"
role = "admin"
grants = [{ folder = "", access = "readwrite" }]
[[users]]
name = "quinn"
grants = [{ folder = "inbox/to-quinn", access = "readwrite" }, { folder = "quinn/notes", access = "readwrite" }]
[[tokens]]
label = "quinn-tok"
user = "quinn"
sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
grants = [{ folder = "quinn/notes", access = "read" }]
"#;

#[test]
fn user_grant_on_another_users_home_is_refused_on_parse_and_save() {
    let bad = BASE.replace("{ folder = \"inbox/to-quinn\", access = \"readwrite\" }", "{ folder = \"morgan/x\", access = \"read\" }");
    let e = Config::parse(&bad).unwrap_err();
    assert!(e.message.contains("private home of user 'morgan'"), "{}", e.message);

    let mut cfg = Config::parse(BASE).unwrap();
    cfg.users[1].grants.push(Grant { folder: "morgan/x".into(), access: Access::Read });
    let dir = test_root().join("scr-save");
    fs::create_dir_all(&dir).unwrap();
    assert!(cfg.save(&dir.join("vault.toml")).is_err());
    assert!(!dir.join("vault.toml").exists());
}

#[test]
fn token_grant_on_another_users_home_is_refused() {
    let bad = BASE.replace("grants = [{ folder = \"quinn/notes\", access = \"read\" }]\n", "grants = [{ folder = \"morgan/x\", access = \"read\" }]\n");
    let e = Config::parse(&bad).unwrap_err();
    assert!(e.message.contains("token 'quinn-tok'") && e.message.contains("'morgan'"), "{}", e.message);
}

#[test]
fn config_without_foreign_grants_loads_and_saves() {
    let cfg = Config::parse(BASE).expect("loads");
    let dir = test_root().join("scr-ok");
    fs::create_dir_all(&dir).unwrap();
    cfg.save(&dir.join("vault.toml")).expect("saves");
    Config::load(&dir.join("vault.toml")).expect("reloads");
}

#[test]
fn user_shares_file_in_data_dir_does_not_change_loading() {
    let dir = test_root().join("scr-shares");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("vault.toml"), BASE).unwrap();
    let before = Config::load(&dir.join("vault.toml")).unwrap();
    fs::create_dir_all(dir.join("user-shares")).unwrap();
    fs::write(
        dir.join("user-shares").join("morgan.toml"),
        r#"[[share]]
id = "us_0001"
owner = "morgan"
path = "morgan/x"
grantee = "quinn"
access = "read"
created_at = "2026-12-17T10:00:00Z"
"#,
    )
    .unwrap();
    // The second row belongs to its own owner, so it lives in its own file.
    fs::write(
        dir.join("user-shares").join("quinn.toml"),
        r#"[[share]]
id = "us_0002"
owner = "quinn"
path = "quinn/notes"
grantee = "morgan"
access = "read"
created_at = "2026-12-17T10:05:00Z"
"#,
    )
    .unwrap();
    let after = Config::load(&dir.join("vault.toml")).expect("still loads");
    assert_eq!(before.users.len(), after.users.len());
    after.save(&dir.join("vault2.toml")).expect("still saves");
    // The shares file was not read, rewritten or removed by the config.
    assert!(fs::read_to_string(dir.join("user-shares").join("morgan.toml")).unwrap().contains("us_0001"));
}
