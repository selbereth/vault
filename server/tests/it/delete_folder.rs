use serde_json::json;

use crate::common::{self, open, seed, setup, token};
use vault::error::Kind;

fn trashed(dir: &std::path::Path, name: &str) -> Vec<std::path::PathBuf> {
    let suffix = format!("-{name}");
    std::fs::read_dir(dir.join(".trash"))
        .map(|rd| rd.flatten().map(|e| e.path()).filter(|p| p.to_string_lossy().ends_with(&suffix)).collect())
        .unwrap_or_default()
}

#[test]
fn an_empty_folder_needs_no_recursive_flag() {
    let dir = setup("df_empty");
    std::fs::create_dir_all(dir.join("notes/projects/hollow/inner")).unwrap();
    let (store, cfg) = open(&dir);
    let r = store.delete_folder(token(&cfg, "alice-rw"), "projects/hollow", false).unwrap();
    assert_eq!((r.files, r.folders), (0, 1));
    assert!(!dir.join("notes/projects/hollow").exists());
}

#[test]
fn a_full_folder_needs_recursive_and_goes_to_trash_whole() {
    let dir = setup("df_full");
    seed(&dir, "projects/old/a.md", "a");
    seed(&dir, "projects/old/sub/b.md", "b");
    seed(&dir, "projects/old/sub/pic.png", "png");
    let (store, cfg) = open(&dir);
    let alice = token(&cfg, "alice-rw");

    let e = store.delete_folder(alice, "projects/old", false).unwrap_err();
    assert_eq!(e.kind, Kind::Conflict, "{e}");
    assert!(dir.join("notes/projects/old/a.md").exists());

    let r = store.delete_folder(alice, "projects/old", true).unwrap();
    assert_eq!((r.files, r.folders), (3, 1));
    assert!(!dir.join("notes/projects/old").exists());
    let kept = trashed(&dir, "old");
    assert_eq!(kept.len(), 1);
    assert_eq!(std::fs::read_to_string(kept[0].join("sub/b.md")).unwrap(), "b");

    // Retention removes a folder entry as a whole once it is old.
    assert_eq!(store.purge_trash_at(u128::MAX, None), 1);
    assert!(trashed(&dir, "old").is_empty());
}

#[test]
fn refused_without_write_access_for_the_root_and_for_notes() {
    let dir = setup("df_refused");
    seed(&dir, "shared/keep/a.md", "a");
    seed(&dir, "secret/keep/a.md", "a");
    let (store, cfg) = open(&dir);
    let alice = token(&cfg, "alice-rw");
    let kind = |t, p: &str| store.delete_folder(t, p, true).unwrap_err().kind;
    assert_eq!(kind(token(&cfg, "bob-ro"), "shared/keep"), Kind::Forbidden);
    assert_eq!(kind(alice, "secret/keep"), Kind::Forbidden);
    assert_eq!(kind(alice, ""), Kind::BadRequest);
    assert_eq!(kind(alice, "projects/../secret"), Kind::BadRequest);
    assert_eq!(kind(alice, "projects/nothing"), Kind::NotFound);
    seed(&dir, "projects/note.md", "n");
    assert_eq!(kind(alice, "projects/note.md"), Kind::NotFound);
    assert!(dir.join("notes/shared/keep/a.md").exists() && dir.join("notes/secret/keep/a.md").exists());
}

#[tokio::test]
async fn delete_folder_is_an_mcp_tool() {
    let dir = setup("df_mcp");
    common::seed(&dir, "projects/gone/a.md", "a");
    let app = vault::http::app(&dir).unwrap();
    let (status, _) = common::e2e::api(&app, common::ALICE, "delete_folder", json!({"path": "projects/gone"})).await;
    assert_eq!(status, 409);
    let (status, v) = common::e2e::api(&app, common::ALICE, "delete_folder", json!({"path": "projects/gone", "recursive": true})).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["files"], 1);
}
