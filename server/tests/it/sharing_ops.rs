//! S14/S19: the one place for share operations (`user_share_ops`).
use crate::common;

use std::fs;

use common::{seed, test_root};
use vault::config::{hash_token, Access, Config, Token};
use vault::store::Store;
use vault::user_share_ops as ops;

const QUINN: &str = "quinn-full-token-sharing-ops-0001";
const NOW: u64 = 1_000_000_000;

fn fixture(name: &str, ann_status: &str) -> (std::path::PathBuf, Store, Config) {
    let dir = test_root().join(format!("sops-{name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("notes")).unwrap();
    let cfg = format!(
        r#"
[[users]]
name = "morgan"
role = "admin"
grants = [{{ folder = "", access = "readwrite" }}]

[[users]]
name = "quinn"
grants = [{{ folder = "quinn", access = "readwrite" }}]

[[users]]
name = "ann"
status = "{ann_status}"
grants = [{{ folder = "ann", access = "readwrite" }}]

[[tokens]]
label = "quinn-full"
user = "quinn"
sha256 = "{n}"
grants = [{{ folder = "quinn", access = "readwrite" }}]
"#,
        n = hash_token(QUINN),
    );
    fs::write(dir.join("vault.toml"), cfg).unwrap();
    seed(&dir, "quinn/plans/a.md", "plan a\n");
    seed(&dir, "ann/own.md", "ann\n");
    let store = Store::open(&dir).unwrap();
    let c = Config::load(&dir.join("vault.toml")).unwrap();
    (dir, store, c)
}

fn session(cfg: &Config, user: &str) -> Token {
    cfg.session_principal(user).expect("session")
}

fn share(cfg: &Config, store: &Store, dir: &std::path::Path, who: &Token, path: &str, with: &str) -> vault::Result<serde_json::Value> {
    ops::share_with(cfg, store, dir, who, path, with, Access::Read, None, NOW)
}

#[test]
fn full_cycle_local() {
    let (dir, store, cfg) = fixture("cycle", "active");
    let (quinn, ann) = (session(&cfg, "quinn"), session(&cfg, "ann"));
    let r = share(&cfg, &store, &dir, &quinn, "quinn/plans/a.md", "ann").unwrap();
    assert_eq!(r["kind"], "local");
    assert_eq!(r["path"], "quinn/plans/a.md");
    assert_eq!(r["with"], "ann");
    assert_eq!(r["access"], "read");
    let id = r["id"].as_str().unwrap().to_string();

    let l = ops::list_shares(&cfg, &store, &dir, &quinn, NOW).unwrap();
    let rows = l["shares"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["id"], id.as_str());
    assert_eq!(rows[0]["kind"], "local");
    assert_eq!(rows[0]["revoked"], false);
    assert_eq!(rows[0]["expired"], false);

    let m = ops::shared_with_me(&cfg, &store, &dir, &ann, NOW).unwrap();
    let rows = m["shared"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["owner"], "quinn");
    assert_eq!(rows[0]["path"], "quinn/plans/a.md");
    assert_eq!(rows[0]["mount"], "@quinn/plans/a.md");
    assert_eq!(rows[0]["access"], "read");

    let rv = ops::revoke_share(&cfg, &store, &dir, &quinn, &id, NOW + 5).unwrap();
    assert_eq!(rv["revoked"], true);
    assert_eq!(rv["id"], id.as_str());
    let l = ops::list_shares(&cfg, &store, &dir, &quinn, NOW + 6).unwrap();
    assert_eq!(l["shares"][0]["revoked"], true);
    let m = ops::shared_with_me(&cfg, &store, &dir, &ann, NOW + 6).unwrap();
    assert!(m["shared"].as_array().unwrap().is_empty());
}

#[test]
fn public_link_has_no_expiry() {
    let (dir, store, cfg) = fixture("public", "active");
    let quinn = session(&cfg, "quinn");
    let r = share(&cfg, &store, &dir, &quinn, "quinn/plans/a.md", "public").unwrap();
    assert_eq!(r["kind"], "public");
    assert_eq!(r["access"], "read");
    assert!(r["id"].as_str().unwrap().starts_with("shl_"));
    assert!(r["url"].as_str().unwrap().contains("?share=shl_"));
    assert!(r["expires_at"].is_null());
    assert_eq!(r["never_expires"], true);
    let l = ops::list_shares(&cfg, &store, &dir, &quinn, NOW).unwrap();
    assert_eq!(l["shares"][0]["kind"], "public");
    let id = r["id"].as_str().unwrap();
    ops::revoke_share(&cfg, &store, &dir, &quinn, id, NOW).unwrap();
}

#[test]
fn unpaired_host_refused() {
    let (dir, store, cfg) = fixture("unpaired", "active");
    let quinn = session(&cfg, "quinn");
    assert!(share(&cfg, &store, &dir, &quinn, "quinn/plans/a.md", "alice@unpaired.example").is_err());
}

#[test]
fn foreign_path_refused_and_no_reshare() {
    let (dir, store, cfg) = fixture("noreshare", "active");
    let (quinn, ann) = (session(&cfg, "quinn"), session(&cfg, "ann"));
    assert!(share(&cfg, &store, &dir, &quinn, "ann/own.md", "ann").is_err());
    assert!(share(&cfg, &store, &dir, &quinn, "ann/own.md", "public").is_err());
    share(&cfg, &store, &dir, &quinn, "quinn/plans/a.md", "ann").unwrap();
    for with in ["quinn", "public", "bob@unpaired.example"] {
        let e = share(&cfg, &store, &dir, &ann, "@quinn/plans/a.md", with).unwrap_err();
        assert!(e.to_string().contains("own"), "{e}");
    }
    assert!(share(&cfg, &store, &dir, &ann, "quinn/plans/a.md", "morgan").is_err());
    assert!(share(&cfg, &store, &dir, &ann, "@quinn/plans/a.md", "quinn").is_err());
}

#[test]
fn revoke_foreign_id_refused() {
    let (dir, store, cfg) = fixture("foreign", "active");
    let (quinn, ann) = (session(&cfg, "quinn"), session(&cfg, "ann"));
    let id = share(&cfg, &store, &dir, &quinn, "quinn/plans/a.md", "ann").unwrap()["id"].as_str().unwrap().to_string();
    let pid = share(&cfg, &store, &dir, &quinn, "quinn/plans/a.md", "public").unwrap()["id"].as_str().unwrap().to_string();
    assert!(ops::revoke_share(&cfg, &store, &dir, &ann, &id, NOW).is_err());
    assert!(ops::revoke_share(&cfg, &store, &dir, &ann, &pid, NOW).is_err());
    assert!(ops::revoke_share(&cfg, &store, &dir, &ann, "pg_nope", NOW).is_err());
    assert!(ops::revoke_share(&cfg, &store, &dir, &ann, "zzz", NOW).is_err());
    assert_eq!(ops::shared_with_me(&cfg, &store, &dir, &ann, NOW).unwrap()["shared"].as_array().unwrap().len(), 1);
}

#[test]
fn disabled_owner_not_listed() {
    // share while quinn is active, then reload the config with quinn disabled
    let (dir, store, cfg) = fixture("disabled", "active");
    let quinn = session(&cfg, "quinn");
    share(&cfg, &store, &dir, &quinn, "quinn/plans/a.md", "ann").unwrap();
    let text = fs::read_to_string(dir.join("vault.toml")).unwrap().replace("name = \"quinn\"\n", "name = \"quinn\"\nstatus = \"disabled\"\n");
    fs::write(dir.join("vault.toml"), text).unwrap();
    let cfg2 = Config::load(&dir.join("vault.toml")).unwrap();
    let ann = session(&cfg2, "ann");
    assert!(ops::shared_with_me(&cfg2, &store, &dir, &ann, NOW).unwrap()["shared"].as_array().unwrap().is_empty());
}
