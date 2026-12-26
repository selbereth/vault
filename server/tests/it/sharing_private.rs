//! S4: `Private::for_user_with_shares` opens listed paths inside other users' homes (reads only;
//! `Private` has no read/write split, the caller keeps writes closed).
use vault::config::{Config, Private};

fn cfg() -> Config {
    Config::parse(
        r#"
[[users]]
name = "sam"
role = "admin"
[[users]]
name = "NICK"
[[users]]
name = "ann"
"#,
    )
    .expect("config")
}

fn p(shares: &[&str]) -> Private {
    Private::for_user_with_shares(&cfg(), "ann", shares)
}

#[test]
fn empty_list_equals_for_user() {
    assert_eq!(p(&[]), Private::for_user(&cfg(), "ann"));
}

#[test]
fn listed_file_opens_only_that_file() {
    let pr = p(&["nick/plans/a.md"]);
    assert!(!pr.blocks("nick/plans/a.md"));
    assert!(pr.blocks("nick/plans/b.md"));
    assert!(pr.blocks("nick/other.md"));
    assert!(pr.blocks("nick"));
}

#[test]
fn listed_folder_opens_children_not_siblings() {
    let pr = p(&["nick/plans"]);
    assert!(!pr.blocks("nick/plans"));
    assert!(!pr.blocks("nick/plans/deep/x.md"));
    assert!(pr.blocks("nick/plansx/x.md"));
    assert!(pr.blocks("nick/secret/x.md"));
}

#[test]
fn parent_chain_traversable_siblings_hidden() {
    let pr = p(&["nick/plans/a"]);
    assert!(!pr.hides_dir("nick"));
    assert!(!pr.hides_dir("nick/plans"));
    assert!(!pr.hides_dir("nick/plans/a"));
    assert!(pr.hides_dir("nick/secret"));
    assert!(pr.hides_dir("nick/plans/b"));
}

#[test]
fn other_homes_and_own_home() {
    let pr = p(&["nick/plans"]);
    assert!(pr.blocks("sam/x.md"));
    assert!(pr.hides_dir("sam"));
    assert!(!pr.blocks("ann/x.md"));
    assert!(!pr.hides_dir("ann"));
    assert!(!pr.blocks("projects/x.md"));
}

#[test]
fn owner_name_case_insensitive() {
    let pr = p(&["NICK/Plans"]);
    assert!(!pr.blocks("nick/Plans/x.md"));
    assert!(!pr.blocks("NICK/Plans/x.md"));
    // only the home name is case-insensitive, the rest stays exact
    assert!(pr.blocks("nick/plans/x.md"));
}

#[test]
fn path_outside_any_home_in_list_opens_nothing_extra() {
    let pr = p(&["projects/x.md"]);
    assert!(pr.blocks("nick/x.md"));
    assert!(pr.blocks("sam/x.md"));
}
