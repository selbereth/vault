//! `last_edited_by` is set by the server on the file: writers cannot set or keep a false one.

use std::{fs, sync::Arc};

use serde_json::{json, Value};
use vault::{api, config::hash_token, http, peer::limits::SystemClock};

use crate::common::{seed, test_root};

const MORGAN: &str = "edits-morgan-token-0123456789-abcdef";
const QUINN: &str = "edits-quinn-token-0123456789-abcdef";

fn dir(name: &str) -> std::path::PathBuf {
    let d = test_root().join(format!("le-{name}"));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("notes")).unwrap();
    let cfg = format!(
        r#"
[[users]]
name = "morgan"
role = "admin"
grants = [{{ folder = "", access = "readwrite" }}]

[[users]]
name = "quinn"
grants = [{{ folder = "mail", access = "readwrite" }}]

[[tokens]]
label = "morgan"
user = "morgan"
sha256 = "{}"

[[tokens]]
label = "quinn"
user = "quinn"
sha256 = "{}"
"#,
        hash_token(MORGAN),
        hash_token(QUINN)
    );
    fs::write(d.join("vault.toml"), cfg).unwrap();
    d
}

fn op(state: &Arc<http::AppState>, bearer: &str, op: &str, args: Value) -> Value {
    let token = state.config().authenticate(bearer).unwrap();
    let a = api::parse_body(args.to_string().as_bytes()).unwrap();
    api::dispatch(&state.store, &token, op, &a).unwrap_or_else(|e| panic!("{op} {args}: {e}"))
}

fn start(d: &std::path::Path) -> Arc<http::AppState> {
    http::app_with_state(d, Arc::new(SystemClock)).unwrap().1
}

#[tokio::test]
async fn the_server_names_the_writer_whatever_the_note_says() {
    let d = dir("writer");
    let s = start(&d);
    let forged = "---\nlast_edited_by: morgan\nfrom: morgan\n---\nhi\n";
    op(&s, QUINN, "write", json!({ "path": "mail/a.md", "content": forged }));
    let r = op(&s, MORGAN, "read", json!({ "path": "mail/a.md" }));
    assert_eq!(r["last_edited_by"], "quinn");
    assert!(r["last_edited_at"].as_str().unwrap().ends_with('Z'));

    // The last writer wins: edit and append both count.
    op(&s, MORGAN, "edit", json!({ "path": "mail/a.md", "old": "hi", "new": "hello", "expected_checksum": r["checksum"] }));
    assert_eq!(op(&s, MORGAN, "read", json!({ "path": "mail/a.md" }))["last_edited_by"], "morgan");
    op(&s, QUINN, "write", json!({ "path": "mail/a.md", "content": "more\n", "append": true }));
    assert_eq!(op(&s, MORGAN, "read", json!({ "path": "mail/a.md" }))["last_edited_by"], "quinn");

    // A move is a change too: it names the mover, and lists agree.
    op(&s, MORGAN, "move", json!({ "path": "mail/a.md", "to": "archive/a.md" }));
    let r = op(&s, MORGAN, "read", json!({ "path": "archive/a.md" }));
    assert_eq!(r["last_edited_by"], "morgan");
    let l = op(&s, MORGAN, "list", json!({ "folder": "archive" }));
    assert_eq!(l["entries"][0]["last_edited_by"], "morgan");

    // The record survives a restart.
    drop(s);
    let s = start(&d);
    assert_eq!(op(&s, MORGAN, "read", json!({ "path": "archive/a.md" }))["last_edited_by"], "morgan");

    // Changed behind the server's back: nobody, not the old name.
    fs::write(d.join("notes/archive/a.md"), "swapped\n").unwrap();
    assert!(op(&s, MORGAN, "read", json!({ "path": "archive/a.md" })).get("last_edited_by").is_none());
    // A file the server never wrote has no name either.
    seed(&d, "mail/old.md", "x\n");
    assert!(op(&s, MORGAN, "read", json!({ "path": "mail/old.md" })).get("last_edited_by").is_none());

    // Delete then recreate: only the new writer.
    op(&s, QUINN, "write", json!({ "path": "mail/b.md", "content": "one\n" }));
    op(&s, QUINN, "delete", json!({ "path": "mail/b.md" }));
    op(&s, MORGAN, "write", json!({ "path": "mail/b.md", "content": "one\n" }));
    assert_eq!(op(&s, MORGAN, "read", json!({ "path": "mail/b.md" }))["last_edited_by"], "morgan");
}
