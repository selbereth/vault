//! `/account/hooks`: the signed-in user's own change hooks (docs/HOOKS.md).
//!
//! - `GET /account/hooks`: the form "Add or replace a hook", and the caller's hooks with Test and
//!   Remove buttons.
//! - `POST /account/hooks`: save a hook (by name). `POST /account/hooks/remove`, `POST /account/hooks/test`.
//!
//! No policy lives here: the form is turned into the same spec the API takes and sent through
//! `hook_ops`. Same rules as `/account/shares`: session needed (none: 303 to `/login`); every POST
//! needs the double-submit CSRF field and a matching `Origin` when the browser sends one; all dynamic
//! text is escaped. Secret headers are typed once; they are never shown again (the list shows names).
//! Leaving the secret box empty on a save keeps the stored secrets.

use std::sync::Arc;

use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode},
    response::Response,
    routing::{get, post},
    Router,
};
use serde_json::{json, Map, Value};

use crate::{
    hook_ops, hook_secrets, hooks,
    http::{AppState, Peer},
    shares_view::{banner, err_status, field, gate, post_prelude, run, Pairs, Who},
    view::{self, esc, Access},
};

const BODY_LIMIT: usize = 32 * 1024;

/// Routes of the hooks page; merged into the router by `http.rs`.
pub fn routes() -> Router<Arc<AppState>> {
    let lim = DefaultBodyLimit::max(BODY_LIMIT);
    Router::new()
        .route("/account/hooks", get(page).post(save_post).layer(lim.clone()))
        .route("/account/hooks/remove", post(remove_post).layer(lim.clone()))
        .route("/account/hooks/test", post(test_post).layer(lim.clone()))
        .route("/account/hooks/secret/{name}", get(secret_page).post(secret_post).layer(lim))
}

/// What to show above the table.
struct Flash {
    note: Option<(bool, String)>,
}

fn page_response(state: &AppState, who: &Who, headers: &HeaderMap, status: StatusCode, flash: Flash) -> Response {
    let list = hook_ops::list(state.store.data_dir(), &who.token);
    let access = Access::Session { token: who.token.clone(), user: who.user.clone() };
    view::page_with_csrf(state, headers, &access, status, "Hooks", "/account/hooks", |csrf| {
        let csrf_in = format!("<input type=\"hidden\" name=\"csrf\" value=\"{}\">", esc(csrf));
        let mut out = String::from("<h1>Hooks</h1>\
<p>A hook calls a webhook when notes in the folders you choose change. It hears only about notes you can read. \
Note contents are never sent. Private, local and link-local addresses need an admin.</p>");
        if let Some((ok, m)) = &flash.note {
            out.push_str(&banner(*ok, m));
        }
        match &list {
            Ok(v) => {
                out.push_str("<h2>Your hooks</h2>");
                let hooks = v["hooks"].as_array().cloned().unwrap_or_default();
                if hooks.is_empty() {
                    out.push_str("<p>No hooks yet.</p>");
                }
                if !hooks.is_empty() {
                    out.push_str("<ul class=\"items\">");
                }
                for h in &hooks {
                    let name = h["name"].as_str().unwrap_or("");
                    let folders: Vec<String> = h["folders"].as_array().map(|a| a.iter().map(|f| f.as_str().unwrap_or("").to_string()).collect()).unwrap_or_default();
                    let folders = folders.iter().map(|f| format!("<code>{}</code>", esc(if f.is_empty() { "/" } else { f }))).collect::<Vec<_>>().join("<br>");
                    let events = h["events"].as_array().map(|a| a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", ")).unwrap_or_default();
                    let events = if events.is_empty() { "all".to_string() } else { events };
                    let secrets = h["secret_header_names"].as_array().map(|a| a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", ")).unwrap_or_default();
                    let status = match h["status"]["state"].as_str() {
                        Some("ready") => "ready".to_string(),
                        Some("missing") => format!("missing: {}", h["status"]["missing_secrets"].as_array().map(|a| a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", ")).unwrap_or_default()),
                        _ => format!("locked: {}", h["status"]["reason"].as_str().unwrap_or("")),
                    };
                    out.push_str(&format!(
                        "<li class=\"item\"><h3 class=\"item-name\">{n}</h3><dl>\
<div><dt>Folders</dt><dd>{f}</dd></div>\
<div><dt>Events</dt><dd>{e}</dd></div>\
<div><dt>Destination</dt><dd><code>{u}</code></dd></div>\
<div><dt>Secret headers</dt><dd>{s}</dd></div>\
<div><dt>Status</dt><dd>{st}</dd></div></dl>\
<p class=\"item-actions\"><a href=\"/account/hooks/secret/{nv}\">Secrets</a>\
<form method=\"post\" action=\"/account/hooks/test\">{csrf_in}<input type=\"hidden\" name=\"name\" value=\"{nv}\"><button type=\"submit\">Test</button></form>\
<form method=\"post\" action=\"/account/hooks/remove\">{csrf_in}<input type=\"hidden\" name=\"name\" value=\"{nv}\"><button type=\"submit\">Remove</button></form></p></li>",
                        n = esc(name),
                        f = folders,
                        e = esc(&events),
                        u = esc(h["url"].as_str().unwrap_or("")),
                        s = esc(&if secrets.is_empty() { "none".to_string() } else { secrets }),
                        st = esc(&status),
                        nv = esc(name),
                    ));
                }
                if !hooks.is_empty() {
                    out.push_str("</ul>");
                }
            }
            Err(e) => out.push_str(&banner(false, &e.message)),
        }
        out.push_str(&format!(
            "<h2>Add or replace a hook</h2>\
<p>Saving with a name that already exists replaces that hook. Folders: one per line or comma separated; <code>/</code> means everything you can read.</p>\
<form class=\"login\" method=\"post\" action=\"/account/hooks\">{csrf_in}\
<label>Name <input name=\"name\" maxlength=\"64\" required></label>\
<label>Folders <textarea name=\"folders\" rows=\"2\" required></textarea></label>\
<label>Events (blank: all) <input name=\"events\" placeholder=\"created, updated, deleted, moved\"></label>\
<label>Match (glob, blank: any) <input name=\"match\" placeholder=\"*.md\"></label>\
<label>Skip changes by these users <input name=\"skip_users\"></label>\
<label>Wait after first change (seconds, at least 10) <input name=\"debounce_secs\" inputmode=\"numeric\" placeholder=\"60\"></label>\
<label>Calls per hour (1 to 60) <input name=\"max_per_hour\" inputmode=\"numeric\" placeholder=\"20\"></label>\
<label>Webhook URL (https) <input name=\"url\" type=\"url\" required></label>\
<label>Headers, one per line as <code>Name: value</code> <textarea name=\"headers\" rows=\"2\"></textarea></label>\
<label>Secret headers (tokens), one per line; shown only by name; empty keeps the stored ones <textarea name=\"secret_headers\" rows=\"2\" autocomplete=\"off\"></textarea></label>\
<button type=\"submit\">Save hook</button></form>"
        ));
        out
    })
}

async fn page(State(state): State<Arc<AppState>>, peer: Peer, headers: HeaderMap) -> Response {
    run(move || match gate(&state, &headers, &peer, "/account/hooks") {
        Ok(who) => page_response(&state, &who, &headers, StatusCode::OK, Flash { note: None }),
        Err(r) => r,
    })
    .await
}

/// Split a list typed in a box: commas or new lines.
fn split(s: &str) -> Vec<String> {
    s.split([',', '\n']).map(str::trim).filter(|x| !x.is_empty()).map(str::to_string).collect()
}

/// `Name: value` lines.
fn header_lines(s: &str) -> std::result::Result<Map<String, Value>, String> {
    let mut m = Map::new();
    for line in s.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let (k, v) = line.split_once(':').ok_or_else(|| "each header line must be 'Name: value'".to_string())?;
        m.insert(k.trim().to_string(), json!(v.trim()));
    }
    Ok(m)
}

/// The form as the spec `hook_ops` takes. Numbers that are not numbers are refused here.
fn spec_from_form(p: &Pairs) -> std::result::Result<Value, String> {
    let num = |k: &str| -> std::result::Result<Option<u64>, String> {
        let t = field(p, k);
        if t.is_empty() {
            return Ok(None);
        }
        t.parse::<u64>().map(Some).map_err(|_| format!("{k} must be a whole number"))
    };
    let folders: Vec<String> = split(field(p, "folders")).into_iter().map(|f| if f == "/" { String::new() } else { f }).collect();
    let mut spec = Map::new();
    spec.insert("name".into(), json!(field(p, "name")));
    spec.insert("folders".into(), json!(folders));
    spec.insert("events".into(), json!(split(field(p, "events"))));
    if !field(p, "match").is_empty() {
        spec.insert("match".into(), json!(field(p, "match")));
    }
    spec.insert("skip_users".into(), json!(split(field(p, "skip_users"))));
    if let Some(d) = num("debounce_secs")? {
        spec.insert("debounce_secs".into(), json!(d));
    }
    if let Some(m) = num("max_per_hour")? {
        spec.insert("max_per_hour".into(), json!(m));
    }
    spec.insert("url".into(), json!(field(p, "url")));
    spec.insert("headers".into(), Value::Object(header_lines(field(p, "headers"))?));
    if !field(p, "secret_headers").trim().is_empty() {
        spec.insert("secret_headers".into(), Value::Object(header_lines(field(p, "secret_headers"))?));
    }
    Ok(Value::Object(spec))
}

async fn save_post(State(state): State<Arc<AppState>>, peer: Peer, headers: HeaderMap, body: Bytes) -> Response {
    run(move || {
        let (who, p) = match post_prelude(&state, &headers, &peer, &body, "/account/hooks", "hook.web_set") {
            Ok(x) => x,
            Err(r) => return r,
        };
        let r = spec_from_form(&p).and_then(|spec| hook_ops::save(state.store.data_dir(), &who.token, spec).map_err(|e| e.message.clone()));
        match r {
            Ok(_) => page_response(&state, &who, &headers, StatusCode::OK, Flash { note: Some((true, "Hook saved.".into())) }),
            Err(m) => page_response(&state, &who, &headers, StatusCode::BAD_REQUEST, Flash { note: Some((false, m)) }),
        }
    })
    .await
}

async fn remove_post(State(state): State<Arc<AppState>>, peer: Peer, headers: HeaderMap, body: Bytes) -> Response {
    run(move || {
        let (who, p) = match post_prelude(&state, &headers, &peer, &body, "/account/hooks/remove", "hook.web_remove") {
            Ok(x) => x,
            Err(r) => return r,
        };
        match hook_ops::remove(state.store.data_dir(), &who.token, field(&p, "name")) {
            Ok(_) => page_response(&state, &who, &headers, StatusCode::OK, Flash { note: Some((true, "Hook removed.".into())) }),
            Err(e) => page_response(&state, &who, &headers, err_status(&e), Flash { note: Some((false, e.message.clone())) }),
        }
    })
    .await
}

async fn test_post(State(state): State<Arc<AppState>>, peer: Peer, headers: HeaderMap, body: Bytes) -> Response {
    run(move || {
        let (who, p) = match post_prelude(&state, &headers, &peer, &body, "/account/hooks/test", "hook.web_test") {
            Ok(x) => x,
            Err(r) => return r,
        };
        let flash = match hook_ops::test(state.store.data_dir(), &who.token, field(&p, "name")) {
            Ok(v) if v["sent"] == json!(true) => Flash { note: Some((true, format!("Test sent (HTTP {}).", v["http_status"]))) },
            Ok(v) => Flash {
                note: Some((false, match v["http_status"].as_u64() {
                    Some(s) => format!("Test not accepted (HTTP {s})."),
                    None => "Test not sent.".to_string(),
                })),
            },
            Err(e) => Flash { note: Some((false, e.message.clone())) },
        };
        page_response(&state, &who, &headers, StatusCode::OK, flash)
    })
    .await
}

/// The secret page of one hook: one password box per secret header. Only names are shown.
fn secret_response(state: &AppState, who: &Who, headers: &HeaderMap, name: &str, flash: Flash) -> Response {
    let file = hooks::of_owner(state.store.data_dir(), &who.user);
    let hook = file.ok().and_then(|f| f.hooks.into_iter().find(|h| h.name == name));
    let access = Access::Session { token: who.token.clone(), user: who.user.clone() };
    let Some(hook) = hook else {
        return view::respond(StatusCode::NOT_FOUND, view::text_page("Not found", "No hook with that name."), &[]);
    };
    let mut names: Vec<String> = hook.required_secrets.clone();
    let hooks::Action::Webhook { secret_headers, .. } = &hook.action;
    for k in secret_headers.keys() {
        if !names.iter().any(|n| n.eq_ignore_ascii_case(k)) {
            names.push(k.clone());
        }
    }
    let status = hook_secrets::status_of(&hook_secrets::read_key(state.store.data_dir()), &hook);
    let status_text = status.text();
    view::page_with_csrf(state, headers, &access, StatusCode::OK, "Hook secrets", "/account/hooks", |csrf| {
        let csrf_in = format!("<input type=\"hidden\" name=\"csrf\" value=\"{}\">", esc(csrf));
        let mut out = format!("<h1>Secrets for {}</h1>", esc(name));
        out.push_str("<p>Values are stored encrypted and are never shown again. Leave a box empty to keep the stored value.</p>");
        out.push_str(&format!("<p>Status: <code>{}</code></p>", esc(&status_text)));
        if let Some((ok, m)) = &flash.note {
            out.push_str(&banner(*ok, m));
        }
        if names.is_empty() {
            out.push_str("<p>This hook has no secret headers.</p>");
        } else {
            out.push_str(&format!("<form class=\"login\" method=\"post\" action=\"/account/hooks/secret/{}\">{csrf_in}", esc(name)));
            for n in &names {
                out.push_str(&format!(
                    "<label>{n} <input type=\"hidden\" name=\"header\" value=\"{nv}\"><input type=\"password\" name=\"value\" autocomplete=\"off\" placeholder=\"{ph}\"></label>",
                    n = esc(n),
                    nv = esc(n),
                    ph = if hook.required_secrets.iter().any(|r| r.eq_ignore_ascii_case(n)) { "required" } else { "stored" },
                ));
            }
            out.push_str("<button type=\"submit\">Save secrets</button></form>");
        }
        out
    })
}

async fn secret_page(State(state): State<Arc<AppState>>, peer: Peer, headers: HeaderMap, Path(name): Path<String>) -> Response {
    run(move || {
        let uri = format!("/account/hooks/secret/{name}");
        match gate(&state, &headers, &peer, &uri) {
            Ok(who) if hooks::name_ok(&name) => secret_response(&state, &who, &headers, &name, Flash { note: None }),
            Ok(_) => view::respond(StatusCode::NOT_FOUND, view::text_page("Not found", "No hook with that name."), &[]),
            Err(r) => r,
        }
    })
    .await
}

/// Pairs of `header` and `value` from the form, in order.
fn secret_pairs(p: &Pairs) -> Vec<(String, String)> {
    let headers: Vec<&String> = p.iter().filter(|(k, _)| k == "header").map(|(_, v)| v).collect();
    let values: Vec<&String> = p.iter().filter(|(k, _)| k == "value").map(|(_, v)| v).collect();
    headers.into_iter().zip(values).map(|(h, v)| (h.trim().to_string(), v.clone())).collect()
}

async fn secret_post(State(state): State<Arc<AppState>>, peer: Peer, headers: HeaderMap, Path(name): Path<String>, body: Bytes) -> Response {
    run(move || {
        let uri = format!("/account/hooks/secret/{name}");
        let (who, p) = match post_prelude(&state, &headers, &peer, &body, &uri, "hook.web_secret") {
            Ok(x) => x,
            Err(r) => return r,
        };
        if !hooks::name_ok(&name) {
            return view::respond(StatusCode::NOT_FOUND, view::text_page("Not found", "No hook with that name."), &[]);
        }
        match hook_ops::set_secrets(state.store.data_dir(), &who.token, &name, &secret_pairs(&p)) {
            Ok(_) => secret_response(&state, &who, &headers, &name, Flash { note: Some((true, "Saved.".into())) }),
            Err(e) => secret_response(&state, &who, &headers, &name, Flash { note: Some((false, e.message.clone())) }),
        }
    })
    .await
}
