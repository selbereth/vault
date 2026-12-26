//! Per-user access settings (`access/policy/<user>.toml`): the split of the old `policy.toml`,
//! damaged files, and what a deleted user leaves behind.

use std::fs;

use vault::access::{inbound::UserPolicy, settings};

use crate::common::setup;

fn legacy_names(d: &std::path::Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(d.join("access")).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with("policy.toml")).collect();
    v.sort();
    v
}

#[test]
fn the_old_file_is_split_into_one_file_per_user_once() {
    let d = setup("settings-split");
    fs::create_dir_all(d.join("access")).unwrap();
    fs::write(d.join("access/policy.toml"), "[alice]\nblock_users = [\"kid@s1.example\"]\nmax_duration_days = 7\n[morgan]\nblock_hosts = [\"bob.example\"]\n[nobody]\naccept_requests = true\n").unwrap();

    assert_eq!(settings::migrate(&d).unwrap(), 2, "the empty section writes no file");
    let alice = settings::load_policy(&d, "alice").unwrap();
    assert_eq!(alice.block_users, vec!["kid@s1.example".to_string()]);
    assert_eq!(alice.max_duration_days, Some(7));
    assert_eq!(settings::load_policy(&d, "morgan").unwrap().block_hosts, vec!["bob.example".to_string()]);
    assert_eq!(settings::load_policy(&d, "nobody").unwrap(), UserPolicy::default());
    assert!(!d.join("access/policy/nobody.toml").exists());
    // The old file is kept under a new name, never deleted.
    let names = legacy_names(&d);
    assert_eq!(names.len(), 1, "{names:?}");
    assert!(names[0].starts_with("policy.toml.migrated-"), "{names:?}");
    // A second run changes nothing.
    assert_eq!(settings::migrate(&d).unwrap(), 0);
    assert_eq!(settings::load_policy(&d, "alice").unwrap(), alice);
}

#[test]
fn a_damaged_old_file_stops_the_split_and_no_policy_is_read() {
    let d = setup("settings-damaged-legacy");
    fs::create_dir_all(d.join("access")).unwrap();
    fs::write(d.join("access/policy.toml"), "[alice\nblock_users = ").unwrap();

    assert!(settings::migrate(&d).is_err());
    assert_eq!(legacy_names(&d), vec!["policy.toml".to_string()], "the old file stays");
    assert!(!d.join("access/policy").exists() || fs::read_dir(d.join("access/policy")).unwrap().next().is_none());
    // Until the split is done, no user's policy is read (so no block is skipped).
    assert!(settings::load_policy(&d, "alice").is_err());
    assert!(settings::load_policy(&d, "morgan").is_err());
}

#[test]
fn a_damaged_user_file_fails_closed_for_that_user_only() {
    let d = setup("settings-damaged-user");
    fs::create_dir_all(d.join("access/policy")).unwrap();
    fs::write(d.join("access/policy/alice.toml"), "block_users = [").unwrap();
    fs::write(d.join("access/policy/morgan.toml"), "block_hosts = [\"bob.example\"]\n").unwrap();

    assert!(settings::load_policy(&d, "alice").is_err());
    assert_eq!(settings::load_policy(&d, "morgan").unwrap().block_hosts, vec!["bob.example".to_string()]);
    // A damaged file is never overwritten by a save for that user.
    let mut p = UserPolicy::default();
    p.block_users.push("x@y.example".into());
    assert!(settings::save_policy(&d, "alice", &p).is_err());
    assert_eq!(fs::read_to_string(d.join("access/policy/alice.toml")).unwrap(), "block_users = [");
}

#[test]
fn deleting_a_user_removes_their_policy_and_a_new_user_inherits_nothing() {
    let d = setup("settings-forget");
    let mut p = UserPolicy::default();
    p.block_users.push("kid@s1.example".into());
    settings::save_policy(&d, "alice", &p).unwrap();
    assert!(d.join("access/policy/alice.toml").exists());

    settings::forget_user(&d, "alice").unwrap();
    assert!(!d.join("access/policy/alice.toml").exists());
    assert_eq!(settings::load_policy(&d, "alice").unwrap(), UserPolicy::default());
}

#[test]
fn saving_the_default_policy_removes_the_file() {
    let d = setup("settings-default");
    let mut p = UserPolicy::default();
    p.accept_requests = false;
    settings::save_policy(&d, "alice", &p).unwrap();
    assert_eq!(settings::load_policy(&d, "alice").unwrap(), p);
    settings::save_policy(&d, "alice", &UserPolicy::default()).unwrap();
    assert!(!d.join("access/policy/alice.toml").exists());
}

// ---- trust: "always accept from this person" --------------------------------------------------

#[test]
fn the_old_trust_file_is_split_per_user_once() {
    let d = setup("settings-trust-split");
    fs::create_dir_all(d.join("access")).unwrap();
    fs::write(d.join("access/offer-trust.json"), r#"{"entries":[["alice","a@h1"],["alice","b@h2"],["alice","a@h1"],["morgan","c@h3"]]}"#).unwrap();

    assert_eq!(settings::migrate(&d).unwrap(), 2);
    assert_eq!(settings::load_trust(&d, "alice").unwrap(), vec!["a@h1".to_string(), "b@h2".to_string()]);
    assert_eq!(settings::load_trust(&d, "morgan").unwrap(), vec!["c@h3".to_string()]);
    assert!(!d.join("access/offer-trust.json").exists());
    assert!(fs::read_dir(d.join("access")).unwrap().any(|e| e.unwrap().file_name().to_string_lossy().starts_with("offer-trust.json.migrated-")));
    assert_eq!(settings::migrate(&d).unwrap(), 0);
    assert_eq!(settings::load_trust(&d, "alice").unwrap().len(), 2);
}

#[test]
fn a_damaged_old_trust_file_trusts_nobody_and_is_not_split() {
    let d = setup("settings-trust-damaged-legacy");
    fs::create_dir_all(d.join("access")).unwrap();
    fs::write(d.join("access/offer-trust.json"), "{not json").unwrap();

    assert!(settings::migrate(&d).is_err());
    assert!(d.join("access/offer-trust.json").exists(), "the old file stays");
    assert!(settings::load_trust(&d, "alice").is_err());
    assert!(settings::save_trust(&d, "alice", &["a@h1".to_string()]).is_err());
}

#[test]
fn a_damaged_user_trust_file_trusts_nobody_for_that_user_and_is_not_overwritten() {
    let d = setup("settings-trust-damaged-user");
    fs::create_dir_all(d.join("access/trust")).unwrap();
    fs::write(d.join("access/trust/alice.json"), "[\"a@h1\"").unwrap();
    fs::write(d.join("access/trust/morgan.json"), "[\"c@h3\"]").unwrap();

    assert!(settings::load_trust(&d, "alice").is_err());
    assert_eq!(settings::load_trust(&d, "morgan").unwrap(), vec!["c@h3".to_string()]);
    assert!(settings::save_trust(&d, "alice", &[]).is_err(), "an empty save must not delete a damaged file either");
    assert_eq!(fs::read_to_string(d.join("access/trust/alice.json")).unwrap(), "[\"a@h1\"");
}

#[test]
fn trusted_hosts_come_from_every_readable_user_file() {
    let d = setup("settings-trust-hosts");
    fs::create_dir_all(d.join("access/trust")).unwrap();
    fs::write(d.join("access/trust/alice.json"), "[\"a@h1\"]").unwrap();
    fs::write(d.join("access/trust/morgan.json"), "[\"c@h3\"").unwrap();
    let hosts = settings::trust_hosts(&d);
    assert_eq!(hosts, vec!["h1".to_string()], "the damaged file is skipped, the good one counts");
}

#[test]
fn deleting_a_user_removes_their_trust_and_a_new_user_inherits_nothing() {
    let d = setup("settings-trust-forget");
    settings::save_trust(&d, "alice", &["a@h1".to_string()]).unwrap();
    settings::save_trust(&d, "morgan", &["c@h3".to_string()]).unwrap();
    settings::forget_user(&d, "alice").unwrap();
    assert!(settings::load_trust(&d, "alice").unwrap().is_empty());
    assert_eq!(settings::load_trust(&d, "morgan").unwrap(), vec!["c@h3".to_string()]);
}

#[test]
fn an_empty_trust_list_is_stored_as_no_file() {
    let d = setup("settings-trust-empty");
    settings::save_trust(&d, "alice", &["a@h1".to_string()]).unwrap();
    assert!(d.join("access/trust/alice.json").exists());
    settings::save_trust(&d, "alice", &[]).unwrap();
    assert!(!d.join("access/trust/alice.json").exists());
}
