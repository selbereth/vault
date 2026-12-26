//! Users' own note rules (docs/USER-NOTE-SCHEMAS.md): set, list and remove through the API, the file
//! layout, the home-only rule, server rules that win, checks on every writer, corrupt and stale files,
//! caps, narrowed tokens, moves, and the web page.
use crate::common::{self, send, test_root, CSRF};

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::Arc,
};

use axum::http::StatusCode;
use serde_json::{json, Value};
use vault::{api, config::hash_token, http, peer::limits::SystemClock, status};

const MORGAN: &str = "nu-morgan-token-0123456789-abcdef";
const QUINN: &str = "nu-quinn-token-0123456789-abcdef";
const QUINN_RO: &str = "nu-quinn-ro-token-0123456789-abcdef";
const PW: &str = "correct-horse-battery";

/// morgan (admin, root readwrite), quinn (own home readwrite). `server_rules` is appended to vault.toml.
fn cfg(server_rules: &str) -> String {
    let h = vault::auth::hash_password(PW).unwrap();
    format!(
        r#"trust_proxy = ["127.0.0.1"]

[[users]]
name = "morgan"
role = "admin"
grants = [{{ folder = "", access = "readwrite" }}]

[[users]]
name = "quinn"
password_hash = "{h}"
grants = [{{ folder = "quinn", access = "readwrite" }}]

[[tokens]]
label = "morgan"
user = "morgan"
sha256 = "{}"

[[tokens]]
label = "quinn"
user = "quinn"
sha256 = "{}"

[[tokens]]
label = "quinn-ro"
user = "quinn"
sha256 = "{}"
grants = [{{ folder = "quinn", access = "read" }}]
{server_rules}"#,
        hash_token(MORGAN),
        hash_token(QUINN),
        hash_token(QUINN_RO)
    )
}

/// A server rule for quinn/out: stamp `author`, a required text field `project`, and a `lane` choice
/// with a default.
const SERVER_RULES: &str = r#"
[[note_schema]]
folder = "quinn/out"
stamp_author = "author"

[[note_schema.field]]
name = "project"
kind = "text"
required = true

[[note_schema.field]]
name = "lane"
kind = "choice"
values = ["a", "b"]
default = "a"
"#;

fn setup(name: &str, server_rules: &str) -> (PathBuf, Arc<http::AppState>) {
    let d = test_root().join(format!("nu-{name}"));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("notes")).unwrap();
    fs::write(d.join("vault.toml"), cfg(server_rules)).unwrap();
    common::seed(&d, "morgan/private/x.md", "y\n");
    let (_, state) = http::app_with_state(&d, Arc::new(SystemClock)).unwrap();
    (d, state)
}

/// One operation as the API runs it, for a bearer token.
fn call(state: &http::AppState, bearer: &str, op: &str, args: Value) -> Result<Value, vault::error::VaultError> {
    let token = state.config().authenticate(bearer).expect("token");
    let a = api::parse_body(args.to_string().as_bytes()).unwrap();
    api::dispatch(&state.store, &token, op, &a)
}

fn set(state: &http::AppState, folder: &str, fields: Value) -> Result<Value, vault::error::VaultError> {
    call(state, QUINN, "set_note_schema", json!({"schema": {"folder": folder, "fields": fields}}))
}

fn status_field() -> Value {
    json!({"name": "status", "kind": "choice", "values": ["open", "done"], "required": true})
}

fn write(state: &http::AppState, path: &str, content: &str) -> Result<Value, vault::error::VaultError> {
    call(state, QUINN, "write", json!({"path": path, "content": content}))
}

#[test]
fn a_user_sets_lists_and_removes_their_own_rule() {
    let (d, st) = setup("own", "");
    let saved = set(&st, "quinn/out", json!([status_field(), {"name": "seen", "kind": "date", "default": "today"}])).unwrap();
    assert_eq!(saved["saved"]["folder"], "quinn/out");
    let path = d.join("schemas/quinn.toml");
    let text = fs::read_to_string(&path).unwrap();
    assert!(!text.contains("owner"), "the owner is the file name, not a key");
    assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    let list = call(&st, QUINN, "list_note_schemas", json!({})).unwrap();
    assert_eq!(list["rules"].as_array().unwrap().len(), 1);
    assert_eq!(list["rules"][0]["fields"][0]["name"], "status");
    assert!(list["error"].is_null());
    // Setting the same folder again replaces the rule.
    set(&st, "quinn/out", json!([{"name": "tag", "kind": "text"}])).unwrap();
    let list = call(&st, QUINN, "list_note_schemas", json!({})).unwrap();
    assert_eq!(list["rules"].as_array().unwrap().len(), 1);
    assert_eq!(list["rules"][0]["fields"][0]["name"], "tag");
    call(&st, QUINN, "remove_note_schema", json!({"folder": "quinn/out"})).unwrap();
    assert!(call(&st, QUINN, "list_note_schemas", json!({})).unwrap()["rules"].as_array().unwrap().is_empty());
    assert!(!path.exists(), "no rules: no file");
    assert_eq!(call(&st, QUINN, "remove_note_schema", json!({"folder": "quinn/out"})).unwrap_err().code(), "not_found");
}

#[test]
fn a_rule_must_be_inside_the_owners_home_and_be_well_formed() {
    let (_d, st) = setup("home", "");
    for bad in ["", "morgan/private", "morgan", "nickx/out", "quinn/../morgan", "/quinn/out"] {
        assert_eq!(set(&st, bad, json!([])).unwrap_err().code(), "bad_request", "folder {bad:?} must be refused");
    }
    // Unknown keys (such as enforce, which a user cannot switch off) and bad field kinds are refused.
    let r = call(&st, QUINN, "set_note_schema", json!({"schema": {"folder": "quinn", "enforce": false}}));
    assert_eq!(r.unwrap_err().code(), "bad_request");
    assert_eq!(set(&st, "quinn", json!([{"name": "x", "kind": "number"}])).unwrap_err().code(), "bad_request");
    assert_eq!(set(&st, "quinn", json!([{"name": "x", "kind": "choice"}])).unwrap_err().code(), "bad_request");
    // The whole home is allowed.
    set(&st, "quinn", json!([{"name": "x", "kind": "text"}])).unwrap();
}

#[test]
fn the_owner_writes_must_meet_the_rule_and_defaults_are_filled() {
    let (d, st) = setup("owner", "");
    set(&st, "quinn/out", json!([status_field(), {"name": "seen", "kind": "date", "default": "today"}])).unwrap();
    // Missing required field: refused, with the field named.
    let e = write(&st, "quinn/out/a.md", "hello\n").unwrap_err();
    assert_eq!(e.code(), "bad_request");
    assert_eq!(e.details.as_ref().unwrap()["field"], "status");
    // A value outside the choices: refused, and the owner sees the options.
    let e = write(&st, "quinn/out/a.md", "---\nstatus: maybe\n---\nhi\n").unwrap_err();
    assert!(e.message.contains("open, done"), "{}", e.message);
    // Valid: written, and the default date is filled in.
    write(&st, "quinn/out/a.md", "---\nstatus: open\n---\nhi\n").unwrap();
    let text = fs::read_to_string(d.join("notes/quinn/out/a.md")).unwrap();
    assert!(text.contains("status: open") && text.contains("seen: 20"), "{text}");
    // Other folders of the home are not affected.
    write(&st, "quinn/other/b.md", "no fields needed\n").unwrap();
}

#[test]
fn other_writers_learn_only_the_field_name() {
    let (d, st) = setup("redact", "");
    set(&st, "quinn/out", json!([status_field()])).unwrap();
    // The check as a writer other than the owner would see it (morgan here, through the store's check).
    let e = status::check_write_in(&d, "quinn/out/c.md", "no frontmatter\n", "morgan").unwrap_err();
    assert_eq!(e.code(), "bad_request");
    assert_eq!(e.details.as_ref().unwrap()["field"], "status");
    assert!(!e.message.contains("open") && !e.message.contains("done") && !e.message.contains("choice"), "{}", e.message);
    let e = status::check_write_in(&d, "quinn/out/c.md", "---\nstatus: maybe\n---\n", "morgan").unwrap_err();
    assert!(!e.message.contains("open") && !e.message.contains("done") && !e.message.contains("options"), "{}", e.message);
    // The owner gets the full message.
    let e = status::check_write_in(&d, "quinn/out/c.md", "---\nstatus: maybe\n---\n", "quinn").unwrap_err();
    assert!(e.message.contains("open, done"));
}

#[test]
fn a_user_rule_cannot_loosen_or_override_a_server_rule() {
    let (d, st) = setup("server", SERVER_RULES);
    // The user tries to make `project` optional with a default, make `lane` something else, and
    // stamp the same `author` name. All three are names the server already defines.
    set(
        &st,
        "quinn/out",
        json!([
            {"name": "project", "kind": "text", "default": "p"},
            {"name": "lane", "kind": "choice", "values": ["x"], "required": true},
            {"name": "mood", "kind": "text", "required": true}
        ]),
    )
    .unwrap();
    // Still required by the server, even though the user offered a default.
    let e = write(&st, "quinn/out/c.md", "no frontmatter\n").unwrap_err();
    assert_eq!(e.details.as_ref().unwrap()["field"], "project");
    // The user's own requirement is added on top.
    let e = write(&st, "quinn/out/c.md", "---\nproject: real\n---\n").unwrap_err();
    assert_eq!(e.details.as_ref().unwrap()["field"], "mood");
    write(&st, "quinn/out/c.md", "---\nproject: real\nmood: calm\n---\nbody\n").unwrap();
    let text = fs::read_to_string(d.join("notes/quinn/out/c.md")).unwrap();
    // The server stamps the writer and fills its own default; the user's `lane: x` and `author` were ignored.
    assert!(text.contains("author: quinn") && text.contains("lane: a") && !text.contains("lane: x"), "{text}");
}

#[test]
fn a_corrupt_file_refuses_writes_into_the_home_until_it_is_moved_aside() {
    let (d, st) = setup("corrupt", "");
    set(&st, "quinn/out", json!([status_field()])).unwrap();
    fs::write(d.join("schemas/quinn.toml"), "this is = not [valid toml").unwrap();
    let e = write(&st, "quinn/out/a.md", "---\nstatus: open\n---\n").unwrap_err();
    assert_eq!(e.code(), "bad_request");
    assert!(!e.message.contains("this is"), "the parser text must not leak: {}", e.message);
    let e = write(&st, "quinn/other/a.md", "x\n").unwrap_err();
    assert_eq!(e.code(), "bad_request", "the whole home refuses writes");
    // Other homes are not affected.
    call(&st, MORGAN, "write", json!({"path": "morgan/private/new.md", "content": "fine\n"})).unwrap();
    // The owner sees the error and can move the file aside.
    let list = call(&st, QUINN, "list_note_schemas", json!({})).unwrap();
    assert!(list["error"].as_str().unwrap().contains("cannot be read"));
    let r = call(&st, QUINN, "remove_note_schema", json!({"folder": "quinn/out"})).unwrap();
    assert!(r["moved_aside"].as_str().unwrap().starts_with("quinn.toml.unreadable-"));
    assert!(!d.join("schemas/quinn.toml").exists());
    write(&st, "quinn/other/a.md", "x\n").unwrap();
    set(&st, "quinn/out", json!([{"name": "tag", "kind": "text"}])).unwrap();
}

#[test]
fn a_file_made_for_an_earlier_user_of_the_name_is_ignored() {
    let (d, st) = setup("stale", "");
    set(&st, "quinn/out", json!([status_field()])).unwrap();
    let path = d.join("schemas/quinn.toml");
    let text = fs::read_to_string(&path).unwrap();
    // Pretend the file was written for a user created at another time.
    fs::write(&path, format!("user_created_at = 5\n{text}")).unwrap();
    write(&st, "quinn/out/a.md", "no fields, the stale rule is ignored\n").unwrap();
    assert!(call(&st, QUINN, "list_note_schemas", json!({})).unwrap()["rules"].as_array().unwrap().is_empty());
    // A new rule replaces the stale file, so the old rules do not come back.
    set(&st, "quinn/new", json!([{"name": "tag", "kind": "text"}])).unwrap();
    let text = fs::read_to_string(&path).unwrap();
    assert!(!text.contains("status") && !text.contains("user_created_at = 5"), "{text}");
}

#[test]
fn caps_are_enforced() {
    let (_d, st) = setup("caps", "");
    for i in 0..20 {
        set(&st, &format!("quinn/r{i}"), json!([])).unwrap();
    }
    assert_eq!(set(&st, "quinn/r20", json!([])).unwrap_err().code(), "bad_request");
    // Replacing one of the 20 is still allowed.
    set(&st, "quinn/r3", json!([{"name": "tag", "kind": "text"}])).unwrap();
    let fields: Vec<Value> = (0..21).map(|i| json!({"name": format!("f{i}"), "kind": "text"})).collect();
    assert_eq!(set(&st, "quinn/r0", json!(fields)).unwrap_err().code(), "bad_request");
    let list = call(&st, QUINN, "list_note_schemas", json!({})).unwrap();
    assert_eq!(list["max_rules"], 20);
    assert_eq!(list["max_fields"], 20);
}

#[test]
fn narrowed_and_read_only_tokens_cannot_set_or_remove_rules() {
    let (_d, st) = setup("tokens", "");
    set(&st, "quinn/out", json!([status_field()])).unwrap();
    // Listing is allowed for any token of the user.
    assert_eq!(call(&st, QUINN_RO, "list_note_schemas", json!({})).unwrap()["rules"].as_array().unwrap().len(), 1);
    assert_eq!(call(&st, QUINN_RO, "set_note_schema", json!({"schema": {"folder": "quinn/x"}})).unwrap_err().code(), "forbidden");
    assert_eq!(call(&st, QUINN_RO, "remove_note_schema", json!({"folder": "quinn/out"})).unwrap_err().code(), "forbidden");
    // A user with no token of their own cannot touch the rules of another user.
    assert!(call(&st, MORGAN, "list_note_schemas", json!({})).unwrap()["rules"].as_array().unwrap().is_empty());
    assert_eq!(call(&st, MORGAN, "remove_note_schema", json!({"folder": "quinn/out"})).unwrap_err().code(), "not_found");
}

#[test]
fn a_note_moved_into_a_governed_folder_must_already_meet_the_rule() {
    let (d, st) = setup("move", "");
    set(&st, "quinn/out", json!([status_field()])).unwrap();
    write(&st, "quinn/a.md", "no fields\n").unwrap();
    let e = call(&st, QUINN, "move", json!({"path": "quinn/a.md", "to": "quinn/out/a.md"})).unwrap_err();
    assert_eq!(e.code(), "bad_request");
    // The source is still where it was: nothing moved.
    assert!(d.join("notes/quinn/a.md").exists());
    write(&st, "quinn/b.md", "---\nstatus: done\n---\n").unwrap();
    call(&st, QUINN, "move", json!({"path": "quinn/b.md", "to": "quinn/out/b.md"})).unwrap();
    assert!(d.join("notes/quinn/out/b.md").exists());
}

#[tokio::test]
async fn the_rules_page_needs_a_session_and_the_csrf_token() {
    let dir = test_root().join("nu-web");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("notes")).unwrap();
    fs::write(dir.join("vault.toml"), cfg("")).unwrap();
    let a = http::app_with_state(&dir, Arc::new(SystemClock)).unwrap().0;
    let ip = ("x-forwarded-for", "10.41.0.1".to_string());
    let r = send(&a, "GET", "/account/schemas", std::slice::from_ref(&ip), "").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);

    let sess = common::login(&a, "quinn", PW, "10.41.0.1").await;
    let h = vec![
        ("cookie", format!("vault_csrf={CSRF}; {sess}")),
        ("x-forwarded-for", "10.41.0.1".to_string()),
        ("content-type", "application/x-www-form-urlencoded".to_string()),
    ];
    let body = format!("csrf={CSRF}&folder=quinn%2Fout&stamp_author=&fields=status+%7C+choice+%7C+yes+%7C+open%2C+done+%7C+");
    let r = send(&a, "POST", "/account/schemas", &h, &body).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.contains("Rule saved."));
    assert!(fs::read_to_string(dir.join("schemas/quinn.toml")).unwrap().contains("status"));
    // No csrf field: refused, nothing saved.
    let r = send(&a, "POST", "/account/schemas", &h, &body.replace(&format!("csrf={CSRF}&"), "")).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // A folder outside the home: refused.
    let r = send(&a, "POST", "/account/schemas", &h, &body.replace("folder=quinn%2Fout", "folder=morgan%2Fprivate")).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert!(!fs::read_to_string(dir.join("schemas/quinn.toml")).unwrap().contains("morgan/private"));
}

#[test]
fn the_three_tools_are_listed_for_users_over_mcp() {
    let (_d, st) = setup("mcp", "");
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).to_string();
    let v = vault::mcp::handle(&st, QUINN, body.as_bytes(), "10.42.0.1").unwrap().expect("a reply");
    let names: Vec<&str> = v["result"]["tools"].as_array().unwrap().iter().filter_map(|t| t["name"].as_str()).collect();
    for want in ["list_note_schemas", "set_note_schema", "remove_note_schema"] {
        assert!(names.contains(&want), "{want} missing from {names:?}");
    }
}

/// quinn's home (as `setup`) plus a local user `ann` with a readwrite grant on her own home only.
fn setup_with_ann(name: &str) -> (PathBuf, Arc<http::AppState>) {
    let d = test_root().join(format!("nu-{name}"));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("notes")).unwrap();
    fs::write(d.join("vault.toml"), format!("{}\n[[users]]\nname = \"ann\"\ngrants = [{{ folder = \"ann\", access = \"readwrite\" }}]\n", cfg(""))).unwrap();
    common::seed(&d, "morgan/private/x.md", "y\n");
    let (_, state) = http::app_with_state(&d, Arc::new(SystemClock)).unwrap();
    (d, state)
}

/// One operation for a token already resolved (a session or a bearer token).
fn run_as(state: &http::AppState, who: &vault::config::Token, op: &str, args: Value) -> Result<Value, vault::error::VaultError> {
    let a = api::parse_body(args.to_string().as_bytes()).unwrap();
    api::dispatch(&state.store, who, op, &a)
}

#[test]
fn a_writer_through_a_share_is_held_to_the_owners_rule() {
    let (d, st) = setup_with_ann("share-writer");
    common::seed(&d, "quinn/out/seed.md", "seed\n");
    set(&st, "quinn/out", json!([status_field()])).unwrap();
    let cfg = st.config();
    let quinn = cfg.authenticate(QUINN).expect("quinn token").clone();
    // quinn shares the folder readwrite with ann; the share is capped at use time by quinn's grant.
    vault::user_share_ops::share_with(&cfg, &st.store, &d, &quinn, "quinn/out", "ann", vault::config::Access::ReadWrite, None, vault::util::now_secs()).unwrap();
    let ann = cfg.session_principal("ann").expect("ann");

    // ann is not the owner: the rule applies to her write, and the message names only the field.
    let e = run_as(&st, &ann, "write", json!({"path": "@quinn/out/c.md", "content": "no frontmatter\n"})).unwrap_err();
    assert_eq!(e.code(), "bad_request");
    assert_eq!(e.details.as_ref().unwrap()["field"], "status");
    assert!(!e.message.contains("open") && !e.message.contains("done") && !e.message.contains("choice"), "{}", e.message);
    assert!(!d.join("notes/quinn/out/c.md").exists(), "a refused write leaves nothing behind");

    // A write that meets the rule goes through.
    run_as(&st, &ann, "write", json!({"path": "@quinn/out/c.md", "content": "---\nstatus: open\n---\n"})).unwrap();
    assert!(d.join("notes/quinn/out/c.md").exists());

    // The owner, writing the same folder, gets the full message.
    let e = run_as(&st, &quinn, "write", json!({"path": "quinn/out/d.md", "content": "---\nstatus: maybe\n---\n"})).unwrap_err();
    assert!(e.message.contains("open, done"), "{}", e.message);
    // ann's refused write named no options; the owner's does.
    let e2 = run_as(&st, &ann, "write", json!({"path": "@quinn/out/e.md", "content": "---\nstatus: maybe\n---\n"})).unwrap_err();
    assert!(!e2.message.contains("open") && !e2.message.contains("done") && !e2.message.contains("options"), "{}", e2.message);
}
