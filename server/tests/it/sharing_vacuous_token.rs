//! A token with declared grants whose user has NO grants is not "full" (no vacuous coverage).
use crate::common;

use std::fs;

use common::{seed, test_root};
use vault::config::{hash_token, Access, Config};
use vault::store::Store;
use vault::user_shares::UserShares;

const NOW: u64 = 1_000;
const T_NARROW: &str = "ann-narrow-token-00000000000001";

#[test]
fn narrowed_token_of_a_user_with_no_grants_sees_no_shares() {
    let dir = test_root().join("svt-narrow");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("notes")).unwrap();
    fs::write(
        dir.join("vault.toml"),
        format!(
            r#"
[[users]]
name = "quinn"
grants = [{{ folder = "quinn", access = "readwrite" }}]

[[users]]
name = "ann"
grants = []

[[tokens]]
label = "narrow"
user = "ann"
sha256 = "{}"
grants = [{{ folder = "ann/docs", access = "read" }}]
"#,
            hash_token(T_NARROW)
        ),
    )
    .unwrap();
    seed(&dir, "quinn/plans/a.md", "plan a\n");
    let store = Store::open(&dir).unwrap();
    let mut s = UserShares::load(&dir).unwrap();
    s.add("quinn", "quinn/plans", "ann", Access::Read, 10).unwrap();
    s.save(&dir).unwrap();
    let cfg = Config::load(&dir.join("vault.toml")).unwrap();
    let t = cfg.authenticate(T_NARROW).expect("token works");
    assert!(store.shares_for_principal(&cfg, &t, NOW).is_empty());
    let t = store.with_shares(&cfg, &t, NOW).unwrap();
    assert!(store.read(&t, "quinn/plans/a.md").is_err());
}
