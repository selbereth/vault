//! S4: `Private::for_user_with_shares` opens listed paths inside other users' homes (reads only;
//! `Private` has no read/write split, the caller keeps writes closed).
use vault::config::{Config, Private};

fn cfg() -> Config {
    Config::parse(
        r#"
[[users]]
name = "morgan"
role = "admin"
[[users]]
name = "QUINN"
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
    let pr = p(&["quinn/plans/a.md"]);
    assert!(!pr.blocks("quinn/plans/a.md"));
    assert!(pr.blocks("quinn/plans/b.md"));
    assert!(pr.blocks("quinn/other.md"));
    assert!(pr.blocks("quinn"));
}

#[test]
fn listed_folder_opens_children_not_siblings() {
    let pr = p(&["quinn/plans"]);
    assert!(!pr.blocks("quinn/plans"));
    assert!(!pr.blocks("quinn/plans/deep/x.md"));
    assert!(pr.blocks("quinn/plansx/x.md"));
    assert!(pr.blocks("quinn/secret/x.md"));
}

#[test]
fn parent_chain_traversable_siblings_hidden() {
    let pr = p(&["quinn/plans/a"]);
    assert!(!pr.hides_dir("quinn"));
    assert!(!pr.hides_dir("quinn/plans"));
    assert!(!pr.hides_dir("quinn/plans/a"));
    assert!(pr.hides_dir("quinn/secret"));
    assert!(pr.hides_dir("quinn/plans/b"));
}

#[test]
fn other_homes_and_own_home() {
    let pr = p(&["quinn/plans"]);
    assert!(pr.blocks("morgan/x.md"));
    assert!(pr.hides_dir("morgan"));
    assert!(!pr.blocks("ann/x.md"));
    assert!(!pr.hides_dir("ann"));
    assert!(!pr.blocks("projects/x.md"));
}

#[test]
fn owner_name_case_insensitive() {
    let pr = p(&["QUINN/Plans"]);
    assert!(!pr.blocks("quinn/Plans/x.md"));
    assert!(!pr.blocks("QUINN/Plans/x.md"));
    // only the home name is case-insensitive, the rest stays exact
    assert!(pr.blocks("quinn/plans/x.md"));
}

#[test]
fn path_outside_any_home_in_list_opens_nothing_extra() {
    let pr = p(&["projects/x.md"]);
    assert!(pr.blocks("quinn/x.md"));
    assert!(pr.blocks("morgan/x.md"));
}
