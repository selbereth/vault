//! Users' own change hooks (docs/HOOKS.md): hook_ops through the API, the file layout, the address
//! rules, migration from the old single file, the web page, and what a hook may see.
use crate::common::{self, send, test_root, CSRF};

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
};

use axum::{http::StatusCode, routing::post, Router};
use serde_json::{json, Value};
use vault::{api, config::hash_token, hooks, http, peer::limits::SystemClock};

const MORGAN: &str = "hu-morgan-token-0123456789-abcdef";
const QUINN: &str = "hu-quinn-token-0123456789-abcdef";
const QUINN_RO: &str = "hu-quinn-ro-token-0123456789-abcdef";
const PW: &str = "correct-horse-battery";

/// morgan (admin, everything), quinn (quinn/ readwrite; a full token, and a read-only narrowed one).
/// `quinn_extra` goes into quinn's `[[users]]` table.
fn cfg(quinn_extra: &str) -> String {
    let h = vault::auth::hash_password(PW).unwrap();
    format!(
        r#"trust_proxy = ["127.0.0.1"]

[[users]]
name = "morgan"
role = "admin"
grants = [{{ folder = "", access = "readwrite" }}]

[[users]]
name = "quinn"
{quinn_extra}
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
"#,
        hash_token(MORGAN),
        hash_token(QUINN),
        hash_token(QUINN_RO)
    )
}

fn setup(name: &str, quinn_extra: &str) -> (PathBuf, Arc<http::AppState>) {
    let d = test_root().join(format!("hu-{name}"));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("notes")).unwrap();
    fs::write(d.join("vault.toml"), cfg(quinn_extra)).unwrap();
    common::seed(&d, "quinn/out/keep.md", "x\n");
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

fn hook(name: &str) -> Value {
    json!({"name": name, "folders": ["quinn/out"], "url": "https://example.com/hook"})
}

#[test]
fn a_user_sets_lists_and_removes_their_own_hook() {
    let (d, st) = setup("own", "");
    let saved = call(
        &st,
        QUINN,
        "set_hook",
        json!({"hook": {
            "name": "mine", "folders": ["quinn/out"], "events": ["created"], "debounce_secs": 30,
            "url": "https://example.com/hook", "headers": {"x-who": "quinn"},
            "secret_headers": {"authorization": "Bearer top-secret-value"}
        }}),
    )
    .unwrap();
    assert_eq!(saved["name"], "mine");
    let list = call(&st, QUINN, "list_hooks", json!({})).unwrap();
    assert_eq!(list["hooks"][0]["secret_header_names"], json!(["authorization"]));
    assert!(!list.to_string().contains("top-secret-value"), "listing echoed a secret");
    assert!(!saved.to_string().contains("top-secret-value"), "save echoed a secret");
    // The user's own file, owner implied (no owner key), mode 600.
    let path = d.join("hooks/quinn.toml");
    let text = fs::read_to_string(&path).unwrap();
    assert!(!text.contains("top-secret-value"), "the secret is stored in plain text");
    assert!(text.contains("\"v1:"), "the secret is not sealed");
    assert!(!text.contains("owner"));
    // Loaded for sending, the value is the one typed in.
    let loaded_secret = match &hooks::load(&d).unwrap()[0].action {
        hooks::Action::Webhook { secret_headers, .. } => secret_headers.get("authorization").cloned(),
    };
    assert_eq!(loaded_secret.as_deref(), Some("Bearer top-secret-value"));
    assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    // Loaded under the owner's name, as a non-admin.
    let loaded = hooks::load(&d).unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].owner, "quinn");
    assert!(!loaded[0].trusted);
    // An update that leaves out secret_headers keeps the stored secret.
    call(&st, QUINN, "set_hook", json!({"hook": hook("mine")})).unwrap();
    assert!(hooks::load(&d).unwrap().len() == 1, "the kept secret still opens");
    // Remove: the list is empty and the file is gone.
    call(&st, QUINN, "remove_hook", json!({"name": "mine"})).unwrap();
    assert!(call(&st, QUINN, "list_hooks", json!({})).unwrap()["hooks"].as_array().unwrap().is_empty());
    assert!(!path.exists());
}

#[test]
fn nobody_sees_or_edits_another_users_hooks() {
    let (d, st) = setup("others", "");
    call(&st, QUINN, "set_hook", json!({"hook": hook("theirs")})).unwrap();
    let before = fs::read_to_string(d.join("hooks/quinn.toml")).unwrap();
    // morgan (an admin) sees none of quinn's hooks and cannot remove or test them.
    assert!(call(&st, MORGAN, "list_hooks", json!({})).unwrap()["hooks"].as_array().unwrap().is_empty());
    assert_eq!(call(&st, MORGAN, "remove_hook", json!({"name": "theirs"})).unwrap_err().code(), "not_found");
    assert_eq!(call(&st, MORGAN, "test_hook", json!({"name": "theirs"})).unwrap_err().code(), "not_found");
    // A hook of the same name that morgan sets is morgan's own file; quinn's file is untouched.
    call(&st, MORGAN, "set_hook", json!({"hook": {"name": "theirs", "folders": [""], "url": "https://example.com/b"}})).unwrap();
    assert_eq!(fs::read_to_string(d.join("hooks/quinn.toml")).unwrap(), before);
    assert!(d.join("hooks/morgan.toml").exists());
    let quinn_list = call(&st, QUINN, "list_hooks", json!({})).unwrap();
    assert_eq!(quinn_list["hooks"].as_array().unwrap().len(), 1);
    assert_eq!(quinn_list["hooks"][0]["url"], "https://example.com/hook");
}

#[test]
fn non_admins_cannot_point_hooks_at_private_addresses() {
    let (d, st) = setup("private", "");
    for url in [
        "http://127.0.0.1:9/x",
        "http://10.1.2.3/x",
        "http://192.0.2.5/x",
        "http://169.254.169.254/latest",
        "http://100.64.0.1/x",
        "http://[::1]/x",
        "http://[fd00::1]/x",
        "http://localhost:9/x",
        "http://intranet/x",
        "https://user:pw@example.com/x",
        "ftp://example.com/x",
    ] {
        let e = call(&st, QUINN, "set_hook", json!({"hook": {"name": "p", "folders": [""], "url": url}})).unwrap_err();
        assert_eq!(e.code(), "bad_request", "{url}");
    }
    assert!(!d.join("hooks/quinn.toml").exists());
    // The admin may use a local address.
    call(&st, MORGAN, "set_hook", json!({"hook": {"name": "p", "folders": [""], "url": "http://127.0.0.1:9/x"}})).unwrap();
    assert!(d.join("hooks/morgan.toml").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_private_destination_is_refused_when_delivering_too() {
    // A hook written straight into the file (as if its name had come to resolve to this machine):
    // delivery must refuse it and never connect.
    let hits = Arc::new(AtomicUsize::new(0));
    let h2 = hits.clone();
    let app = Router::new().route(
        "/hook",
        post(move || {
            let h2 = h2.clone();
            async move {
                h2.fetch_add(1, Ordering::SeqCst);
                "ok"
            }
        }),
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });

    let (d, _st) = setup("deliver", "");
    fs::create_dir_all(d.join("hooks")).unwrap();
    fs::write(
        d.join("hooks/quinn.toml"),
        format!("[[hook]]\nname = \"p\"\nfolders = [\"\"]\n[hook.action]\ntype = \"webhook\"\nurl = \"http://127.0.0.1:{port}/hook\"\n"),
    )
    .unwrap();
    let hook = hooks::load(&d).unwrap().remove(0);
    let sample = hooks::make_seen_sample(&hook);
    let f = hooks::deliver(&hook, &[sample]).await.unwrap_err();
    assert!(!f.retry, "a refusal is not retried");
    assert_eq!(hits.load(Ordering::SeqCst), 0, "the private address was connected to");

    // The resolver's filter itself: only public addresses survive for a non-admin.
    let pub_ip: std::net::SocketAddr = "93.184.216.34:443".parse().unwrap();
    let loc: std::net::SocketAddr = "127.0.0.1:443".parse().unwrap();
    assert_eq!(hooks::allowed_addrs(vec![loc, pub_ip], false), vec![pub_ip]);
    assert_eq!(hooks::allowed_addrs(vec![loc, pub_ip], true), vec![loc, pub_ip]);
    assert!(!hooks::is_public("::ffff:10.0.0.1".parse().unwrap()));
    assert!(!hooks::is_public("64:ff9b::a00:1".parse().unwrap()));
    assert!(hooks::is_public("2606:4700::1111".parse().unwrap()));
}

#[test]
fn no_server_file_path_or_foreign_owner_can_be_given() {
    let (d, st) = setup("nofile", "");
    for spec in [
        json!({"name": "a", "folders": [""], "url": "https://example.com/x", "secret_headers_file": "hooks/x.headers"}),
        json!({"name": "a", "folders": [""], "url": "https://example.com/x", "owner": "morgan"}),
        json!({"name": "a", "folders": ["../morgan"], "url": "https://example.com/x"}),
        json!({"name": "../a", "folders": [""], "url": "https://example.com/x"}),
        json!({"name": "a", "folders": [""], "url": "https://example.com/x", "headers": {"host": "evil"}}),
        json!({"name": "a", "folders": [""], "url": "https://example.com/x", "headers": {"x-ok": "a\r\nb"}}),
        json!({"name": "a", "folders": [""], "url": "https://example.com/x", "body": {"n": null}}),
    ] {
        let e = call(&st, QUINN, "set_hook", json!({"hook": spec.clone()})).unwrap_err();
        assert_eq!(e.code(), "bad_request", "{spec}");
    }
    assert!(!d.join("hooks/quinn.toml").exists());
}

#[test]
fn the_old_single_file_is_split_per_user_and_nothing_is_lost() {
    let (d, _st) = setup("migrate", "");
    fs::create_dir_all(d.join("hooks")).unwrap();
    fs::write(d.join("hooks/mail.headers"), "# token\nAuthorization: Bearer s3cret\n").unwrap();
    fs::write(
        d.join("hooks.toml"),
        r#"
[[hook]]
name = "mail"
owner = "morgan"
folders = ["quinn/out"]
[hook.action]
type = "webhook"
url = "https://example.com/hook"
secret_headers_file = "hooks/mail.headers"

[[hook]]
name = "nicks"
owner = "quinn"
folders = ["quinn/out"]
[hook.action]
type = "webhook"
url = "https://example.com/n"
"#,
    )
    .unwrap();
    assert_eq!(hooks::migrate(&d).unwrap(), 2);
    assert!(!d.join("hooks.toml").exists());
    let backups: Vec<String> = fs::read_dir(&d)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.starts_with("hooks.toml.migrated-"))
        .collect();
    assert_eq!(backups.len(), 1);
    let all = hooks::load(&d).unwrap();
    assert_eq!(all.len(), 2);
    let mail = all.iter().find(|h| h.name == "mail").unwrap();
    assert!(mail.trusted, "an admin's hook stays an admin's");
    let hooks::Action::Webhook { secret_headers, .. } = &mail.action;
    assert_eq!(secret_headers.get("Authorization").map(String::as_str), Some("Bearer s3cret"), "the secret file must keep working");
    assert!(!all.iter().find(|h| h.name == "nicks").unwrap().trusted);
    // Nothing left to move.
    assert_eq!(hooks::migrate(&d).unwrap(), 0);

    // A name that already exists in the user's file stops the migration and keeps the old file.
    fs::write(d.join("hooks.toml"), "[[hook]]\nname = \"nicks\"\nowner = \"quinn\"\nfolders = [\"\"]\n[hook.action]\ntype = \"webhook\"\nurl = \"https://example.com/z\"\n").unwrap();
    assert!(hooks::migrate(&d).is_err());
    assert!(d.join("hooks.toml").exists());
}

#[test]
fn a_hook_is_never_told_of_notes_its_owner_cannot_read() {
    let (d, st) = setup("unreadable", "");
    call(&st, QUINN, "set_hook", json!({"hook": {"name": "all", "folders": [""], "url": "https://example.com/x"}})).unwrap();
    let hook = hooks::load(&d).unwrap().remove(0);
    let cfg = st.config();
    let change = |path: &str| hooks::Change { kind: hooks::Kind::Created, path: path.into(), from: None, actor: "morgan".into() };
    assert!(hooks::matches(&st, &cfg, &hook, &change("morgan/private/x.md")).is_none());
    assert!(hooks::matches(&st, &cfg, &hook, &change("quinn/out/keep.md")).is_some());
}

#[test]
fn read_only_and_narrowed_tokens_cannot_change_or_list_hooks() {
    let (_d, st) = setup("ro", "");
    assert_eq!(call(&st, QUINN_RO, "list_hooks", json!({})).unwrap_err().code(), "forbidden");
    assert_eq!(call(&st, QUINN_RO, "set_hook", json!({"hook": hook("x")})).unwrap_err().code(), "forbidden");
    assert_eq!(call(&st, QUINN_RO, "remove_hook", json!({"name": "x"})).unwrap_err().code(), "forbidden");
    assert_eq!(call(&st, QUINN_RO, "test_hook", json!({"name": "x"})).unwrap_err().code(), "forbidden");
}

#[test]
fn users_get_floors_and_caps() {
    let (_d, st) = setup("caps", "");
    for bad in [
        json!({"name": "a", "folders": [""], "url": "https://example.com/x", "debounce_secs": 5}),
        json!({"name": "a", "folders": [""], "url": "https://example.com/x", "max_per_hour": 100}),
        json!({"name": "a", "folders": [""], "url": "https://example.com/x", "max_per_hour": 0}),
    ] {
        let e = call(&st, QUINN, "set_hook", json!({"hook": bad})).unwrap_err();
        assert_eq!(e.code(), "bad_request");
    }
    for i in 0..20 {
        call(&st, QUINN, "set_hook", json!({"hook": hook(&format!("h{i}"))})).unwrap();
    }
    let e = call(&st, QUINN, "set_hook", json!({"hook": hook("h20")})).unwrap_err();
    assert_eq!(e.code(), "bad_request");
    assert!(e.message.contains("20"), "{}", e.message);
    // Replacing one of the twenty is still allowed.
    call(&st, QUINN, "set_hook", json!({"hook": hook("h3")})).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn test_sends_are_rate_limited_and_report_only_the_status() {
    let hits = Arc::new(AtomicUsize::new(0));
    let h2 = hits.clone();
    let app = Router::new().route(
        "/hook",
        post(move || {
            let h2 = h2.clone();
            async move {
                h2.fetch_add(1, Ordering::SeqCst);
                "ok"
            }
        }),
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });

    let (_d, st) = setup("test", "");
    // morgan is an admin, so a local receiver is allowed here.
    call(&st, MORGAN, "set_hook", json!({"hook": {"name": "t", "folders": [""], "url": format!("http://127.0.0.1:{port}/hook")}})).unwrap();
    let v = call(&st, MORGAN, "test_hook", json!({"name": "t"})).unwrap();
    assert_eq!(v, json!({"sent": true, "http_status": 200}));
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    let e = call(&st, MORGAN, "test_hook", json!({"name": "t"})).unwrap_err();
    assert_eq!(e.code(), "rate_limited");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[test]
fn a_file_for_a_disabled_or_earlier_user_is_not_loaded() {
    let (d, st) = setup("stamp", "created_at = 5");
    call(&st, QUINN, "set_hook", json!({"hook": hook("all")})).unwrap();
    assert_eq!(hooks::load(&d).unwrap().len(), 1);
    // Deleted and created again under the same name: the file belongs to the earlier user.
    fs::write(d.join("vault.toml"), cfg("created_at = 6")).unwrap();
    assert!(hooks::load(&d).unwrap().is_empty());
    // Disabled: nothing runs.
    fs::write(d.join("vault.toml"), cfg("created_at = 5\nstatus = \"disabled\"")).unwrap();
    assert!(hooks::load(&d).unwrap().is_empty());
}

#[tokio::test]
async fn the_hooks_page_needs_a_session_and_the_csrf_token() {
    let dir = test_root().join("hu-web");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("notes")).unwrap();
    fs::write(dir.join("vault.toml"), cfg("")).unwrap();
    let a = http::app_with_state(&dir, Arc::new(SystemClock)).unwrap().0;
    let ip = ("x-forwarded-for", "10.40.0.1".to_string());
    let r = send(&a, "GET", "/account/hooks", std::slice::from_ref(&ip), "").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);

    let sess = common::login(&a, "quinn", PW, "10.40.0.1").await;
    let h = vec![
        ("cookie", format!("vault_csrf={CSRF}; {sess}")),
        ("x-forwarded-for", "10.40.0.1".to_string()),
        ("content-type", "application/x-www-form-urlencoded".to_string()),
    ];
    let body = format!(
        "csrf={CSRF}&name=web&folders=quinn%2Fout&events=created&match=&skip_users=&debounce_secs=&max_per_hour=&url=https%3A%2F%2Fexample.com%2Fhook&headers=&secret_headers=x-tok%3A+SECRET-WEB-1"
    );
    let r = send(&a, "POST", "/account/hooks", &h, &body).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.contains("Hook saved."));
    assert!(!r.body.contains("SECRET-WEB-1"), "the page echoed a secret");
    let stored = fs::read_to_string(dir.join("hooks/quinn.toml")).unwrap();
    assert!(!stored.contains("SECRET-WEB-1"), "the web secret is stored in plain text");
    assert!(stored.contains("\"v1:"));

    // No csrf field: refused, nothing saved.
    let r = send(&a, "POST", "/account/hooks", &h, &body.replace(&format!("csrf={CSRF}&"), "")).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // A private destination: refused by the same rule as the API.
    let r = send(&a, "POST", "/account/hooks", &h, &body.replace("https%3A%2F%2Fexample.com%2Fhook", "http%3A%2F%2F127.0.0.1%2Fx")).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert!(fs::read_to_string(dir.join("hooks/quinn.toml")).unwrap().contains("https://example.com/hook"));
}

// ---- secrets at rest, required secrets, keys, startup encryption, the secret page ----

use vault::hook_secrets::{self, Key};

fn secret_of(h: &hooks::Hook, header: &str) -> Option<String> {
    match &h.action {
        hooks::Action::Webhook { secret_headers, .. } => secret_headers.get(header).cloned(),
    }
}

fn key_file(d: &std::path::Path) -> PathBuf {
    d.join("keys/hooks.key")
}

#[test]
fn a_sealed_value_only_opens_for_its_own_hook_and_header() {
    let (d, st) = setup("bind", "");
    call(&st, QUINN, "set_hook", json!({"hook": {"name": "a", "folders": [""], "url": "https://example.com/x",
        "secret_headers": {"authorization": "Bearer AAA", "x-other": "BBB"}}})).unwrap();
    call(&st, QUINN, "set_hook", json!({"hook": {"name": "b", "folders": [""], "url": "https://example.com/y",
        "secret_headers": {"authorization": "Bearer CCC"}}})).unwrap();
    assert_eq!(hooks::load(&d).unwrap().len(), 2);
    // Swap the sealed values of "a" and "b" in the file: neither opens any more.
    let path = d.join("hooks/quinn.toml");
    let text = fs::read_to_string(&path).unwrap();
    let file: hooks::UserFile = toml::from_str(&text).unwrap();
    let sealed_a = secret_of(&file.hooks[0], "authorization").unwrap();
    let sealed_b = secret_of(&file.hooks[1], "authorization").unwrap();
    fs::write(&path, text.replace(&sealed_a, "@@A@@").replace(&sealed_b, &sealed_a).replace("@@A@@", &sealed_b)).unwrap();
    assert!(hooks::load(&d).unwrap().is_empty(), "values moved between hooks must not open");
}

#[test]
fn a_missing_or_wrong_key_switches_off_only_those_hooks_and_keeps_the_ciphertext() {
    let (d, st) = setup("keys", "");
    call(&st, QUINN, "set_hook", json!({"hook": {"name": "s", "folders": [""], "url": "https://example.com/x",
        "secret_headers": {"authorization": "Bearer keyed"}}})).unwrap();
    call(&st, QUINN, "set_hook", json!({"hook": {"name": "plain", "folders": [""], "url": "https://example.com/y"}})).unwrap();
    let path = d.join("hooks/quinn.toml");
    let before = fs::read_to_string(&path).unwrap();
    assert_eq!(fs::metadata(key_file(&d)).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(hooks::load(&d).unwrap().len(), 2);

    // Key gone: the secret hook is off with a reason, the other still loads, nothing is re-keyed.
    let key_bytes = fs::read(key_file(&d)).unwrap();
    fs::remove_file(key_file(&d)).unwrap();
    let loaded = hooks::load(&d).unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].name, "plain");
    let list = call(&st, QUINN, "list_hooks", json!({})).unwrap();
    let row = list["hooks"].as_array().unwrap().iter().find(|h| h["name"] == "s").unwrap().clone();
    assert_eq!(row["status"]["state"], "locked");
    assert!(!key_file(&d).exists(), "loading must not make a key");
    assert_eq!(fs::read_to_string(&path).unwrap(), before, "ciphertext was changed");
    // Saving a new secret is refused too: no new key over existing ciphertext.
    assert!(call(&st, QUINN, "set_hook", json!({"hook": {"name": "new", "folders": [""], "url": "https://example.com/z",
        "secret_headers": {"authorization": "Bearer new"}}})).is_err());
    assert!(!key_file(&d).exists());

    // Wrong key: same result, ciphertext kept.
    fs::create_dir_all(d.join("keys")).unwrap();
    fs::write(key_file(&d), [7u8; 32]).unwrap();
    let loaded = hooks::load(&d).unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(fs::read_to_string(&path).unwrap(), before);
    // The right key again: all hooks load.
    fs::write(key_file(&d), key_bytes).unwrap();
    assert_eq!(hooks::load(&d).unwrap().len(), 2);
}

#[test]
fn a_key_is_made_only_when_nothing_is_sealed_yet() {
    let (d, st) = setup("keymake", "");
    assert!(matches!(hook_secrets::read_key(&d), Key::Missing));
    call(&st, QUINN, "set_hook", json!({"hook": {"name": "p", "folders": [""], "url": "https://example.com/x"}})).unwrap();
    assert!(!key_file(&d).exists(), "no secret, no key");
    call(&st, QUINN, "set_hook", json!({"hook": {"name": "s", "folders": [""], "url": "https://example.com/x",
        "secret_headers": {"authorization": "Bearer one"}}})).unwrap();
    assert!(matches!(hook_secrets::read_key(&d), Key::Ready(_)));
    assert_eq!(fs::metadata(key_file(&d)).unwrap().permissions().mode() & 0o777, 0o600);
    // The key path defaults inside the data dir when the variable is not set (tests do not set it).
    assert_eq!(hook_secrets::key_path(&d).0, key_file(&d));
    assert!(hook_secrets::key_path(&d).1);
}

#[test]
fn plain_secrets_found_at_startup_are_sealed() {
    let (d, _st) = setup("protect", "");
    fs::create_dir_all(d.join("hooks")).unwrap();
    fs::write(
        d.join("hooks/quinn.toml"),
        "[[hook]]\nname = \"old\"\nfolders = [\"\"]\n[hook.action]\ntype = \"webhook\"\nurl = \"https://example.com/x\"\n[hook.action.secret_headers]\nauthorization = \"Bearer plain-old\"\n",
    )
    .unwrap();
    assert_eq!(hooks::load(&d).unwrap().len(), 0, "a plain secret is not sent");
    assert_eq!(hooks::protect(&d).unwrap(), 1);
    let text = fs::read_to_string(d.join("hooks/quinn.toml")).unwrap();
    assert!(!text.contains("plain-old"));
    let loaded = hooks::load(&d).unwrap();
    assert_eq!(secret_of(&loaded[0], "authorization").as_deref(), Some("Bearer plain-old"));
    assert_eq!(hooks::protect(&d).unwrap(), 0, "nothing left to seal");
}

#[test]
fn the_migration_seals_secrets_and_leaves_no_plain_copy_it_made() {
    let (d, _st) = setup("sealmig", "");
    fs::create_dir_all(d.join("hooks")).unwrap();
    fs::write(d.join("hooks/mail.headers"), "Authorization: Bearer mig-secret\n").unwrap();
    fs::write(
        d.join("hooks.toml"),
        "[[hook]]\nname = \"mail\"\nowner = \"morgan\"\nfolders = [\"\"]\n[hook.action]\ntype = \"webhook\"\nurl = \"https://example.com/h\"\nsecret_headers_file = \"hooks/mail.headers\"\n",
    )
    .unwrap();
    assert_eq!(hooks::migrate(&d).unwrap(), 1);
    let user_text = fs::read_to_string(d.join("hooks/morgan.toml")).unwrap();
    assert!(!user_text.contains("mig-secret"));
    for entry in fs::read_dir(&d).unwrap().filter_map(|e| e.ok()) {
        let p = entry.path();
        if p.is_file() && entry.file_name().to_string_lossy().starts_with("hooks.toml.migrated-") {
            assert!(!fs::read_to_string(&p).unwrap().contains("mig-secret"), "the backup holds a secret");
        }
    }
    // The headers file is reported, not deleted; the hook still opens.
    assert!(d.join("hooks/mail.headers").exists());
    let loaded = hooks::load(&d).unwrap();
    assert_eq!(secret_of(&loaded[0], "Authorization").as_deref(), Some("Bearer mig-secret"));
}

#[test]
fn required_secrets_hold_a_hook_until_they_are_typed_in() {
    let (d, st) = setup("required", "");
    call(&st, MORGAN, "set_hook", json!({"hook": {"name": "req", "folders": [""], "url": "https://example.com/x",
        "required_secrets": ["authorization"]}})).unwrap();
    let list = call(&st, MORGAN, "list_hooks", json!({})).unwrap();
    let row = &list["hooks"][0];
    assert_eq!(row["status"]["state"], "missing");
    assert_eq!(row["status"]["missing_secrets"], json!(["authorization"]));
    assert!(hooks::load(&d).unwrap().is_empty(), "a hook with missing secrets does not send");
    assert_eq!(call(&st, MORGAN, "test_hook", json!({"name": "req"})).unwrap_err().code(), "bad_request");
    // The web-form path types the value in; the hook becomes ready and loads.
    let pairs = vec![("authorization".to_string(), "Bearer typed-in".to_string())];
    let r = hook_ops_set(&st, MORGAN, "req", &pairs).unwrap();
    assert_eq!(r["status"]["state"], "ready");
    assert!(!r.to_string().contains("typed-in"));
    let loaded = hooks::load(&d).unwrap();
    assert_eq!(secret_of(&loaded[0], "authorization").as_deref(), Some("Bearer typed-in"));
    // A header the hook does not declare is refused.
    let bad = vec![("x-other".to_string(), "v".to_string())];
    assert!(hook_ops_set(&st, MORGAN, "req", &bad).is_err());
}

fn hook_ops_set(st: &http::AppState, bearer: &str, name: &str, pairs: &[(String, String)]) -> Result<Value, vault::error::VaultError> {
    let token = st.config().authenticate(bearer).expect("token");
    vault::hook_ops::set_secrets(st.store.data_dir(), &token, name, pairs)
}

#[tokio::test]
async fn the_secret_link_uses_the_configured_public_name_and_the_page_needs_a_session() {
    let (d, st) = setup("link", "");
    let cfg_text = fs::read_to_string(d.join("vault.toml")).unwrap();
    fs::write(d.join("vault.toml"), format!("{cfg_text}\n[peer]\nhost = \"vault.test\"\n")).unwrap();
    let (a, st2) = http::app_with_state(&d, Arc::new(SystemClock)).unwrap();
    let r = call(&st2, QUINN, "set_hook", json!({"hook": {"name": "need", "folders": ["quinn/out"], "url": "https://example.com/x",
        "required_secrets": ["authorization"]}})).unwrap();
    assert_eq!(r["status"]["state"], "missing");
    assert_eq!(r["secret_link"]["url"], "http://vault.test/account/hooks/secret/need");
    assert_eq!(r["secret_link"]["path"], "/account/hooks/secret/need");
    let _ = st;

    // Signed out: sent to sign-in, with the same page as the way back.
    let ip = ("x-forwarded-for", "10.41.0.1".to_string());
    let r = send(&a, "GET", "/account/hooks/secret/need", std::slice::from_ref(&ip), "").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(r.header("location").starts_with("/login?next=%2Faccount%2Fhooks%2Fsecret%2Fneed"), "{}", r.header("location"));

    // Signed in: the page lists the header name, never a value; saving seals the value.
    let sess = common::login(&a, "quinn", PW, "10.41.0.1").await;
    let h = vec![
        ("cookie", format!("vault_csrf={CSRF}; {sess}")),
        ("x-forwarded-for", "10.41.0.1".to_string()),
        ("content-type", "application/x-www-form-urlencoded".to_string()),
    ];
    let r = send(&a, "GET", "/account/hooks/secret/need", &h, "").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.contains("authorization"));
    let body = format!("csrf={CSRF}&header=authorization&value=Bearer+page-secret-7");
    let r = send(&a, "POST", "/account/hooks/secret/need", &h, &body).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(!r.body.contains("page-secret-7"), "the page echoed the secret");
    let stored = fs::read_to_string(d.join("hooks/quinn.toml")).unwrap();
    assert!(!stored.contains("page-secret-7"), "stored in plain text");
    assert!(hooks::load(&d).unwrap().iter().any(|h| secret_of(h, "authorization").as_deref() == Some("Bearer page-secret-7")));
    // Without the csrf field the save is refused and nothing changes.
    let r = send(&a, "POST", "/account/hooks/secret/need", &h, &format!("header=authorization&value=other")).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(fs::read_to_string(d.join("hooks/quinn.toml")).unwrap(), stored);
}
