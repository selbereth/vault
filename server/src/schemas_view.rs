//! `/account/schemas`: the signed-in user's own note rules for their home (docs/USER-NOTE-SCHEMAS.md).
//!
//! - `GET /account/schemas`: the caller's rules with a Remove button each, and the form "Add or replace a rule".
//! - `POST /account/schemas`: save a rule (keyed by folder). `POST /account/schemas/remove`.
//!
//! No policy lives here: the form becomes the same spec `schema_ops` takes. Same rules as
//! `/account/hooks`: a session is needed (none: 303 to `/login`); every POST needs the double-submit CSRF
//! field and a matching `Origin` when the browser sends one; dynamic text is escaped.
//!
//! Fields are typed one per line as `name | kind | required | values | default`; `values` is a
//! comma-separated list for a choice field, and `required` is `yes` or `no`.

use std::sync::Arc;

use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode},
    response::Response,
    routing::{get, post},
    Router,
};
use serde_json::{json, Map, Value};

use crate::{
    schema_ops,
    http::{AppState, Peer},
    shares_view::{banner, err_status, field, gate, post_prelude, run, Pairs, Who},
    view::{self, esc, Access},
};

const BODY_LIMIT: usize = 32 * 1024;

/// Routes of the note-rules page; merged into the router by `http.rs`.
pub fn routes() -> Router<Arc<AppState>> {
    let lim = DefaultBodyLimit::max(BODY_LIMIT);
    Router::new()
        .route("/account/schemas", get(page).post(save_post).layer(lim.clone()))
        .route("/account/schemas/remove", post(remove_post).layer(lim))
}

/// What to show above the table.
struct Flash {
    note: Option<(bool, String)>,
}

fn page_response(state: &AppState, who: &Who, headers: &HeaderMap, status: StatusCode, flash: Flash) -> Response {
    let list = schema_ops::list(state.store.data_dir(), &who.token);
    let access = Access::Session { token: who.token.clone(), user: who.user.clone() };
    view::page_with_csrf(state, headers, &access, status, "Note rules", "/account/schemas", |csrf| {
        let csrf_in = format!("<input type=\"hidden\" name=\"csrf\" value=\"{}\">", esc(csrf));
        let mut out = String::from("<h1>Note rules</h1>\
<p>Rules for folders in your home. Every note written there must meet them, whoever writes it. \
A rule can add required fields or fill in defaults; the server's own rules still apply and win.</p>");
        if let Some((ok, m)) = &flash.note {
            out.push_str(&banner(*ok, m));
        }
        match &list {
            Ok(v) => {
                if let Some(e) = v["error"].as_str() {
                    out.push_str(&banner(false, e));
                }
                out.push_str("<h2>Your rules</h2>");
                let rules = v["rules"].as_array().cloned().unwrap_or_default();
                if rules.is_empty() {
                    out.push_str("<p>No rules yet.</p>");
                }
                if !rules.is_empty() {
                    out.push_str("<ul class=\"items\">");
                }
                for r in &rules {
                    let folder = r["folder"].as_str().unwrap_or("");
                    let stamp = r["stamp_author"].as_str().unwrap_or("none");
                    let fields: Vec<String> = r["fields"]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .map(|f| {
                                    let mut s = format!("{} ({})", f["name"].as_str().unwrap_or(""), f["kind"].as_str().unwrap_or(""));
                                    if f["required"] == json!(true) {
                                        s.push_str(" required");
                                    }
                                    s
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    out.push_str(&format!(
                        "<li class=\"item\"><h3 class=\"item-name\"><code>{f}</code></h3><dl>\
<div><dt>Stamp author</dt><dd>{s}</dd></div>\
<div><dt>Fields</dt><dd>{d}</dd></div></dl>\
<p class=\"item-actions\"><form method=\"post\" action=\"/account/schemas/remove\">{csrf_in}<input type=\"hidden\" name=\"folder\" value=\"{fv}\"><button type=\"submit\">Remove</button></form></p></li>",
                        f = esc(folder),
                        s = esc(stamp),
                        d = esc(&if fields.is_empty() { "none".to_string() } else { fields.join(", ") }),
                        fv = esc(folder),
                    ));
                }
                if !rules.is_empty() {
                    out.push_str("</ul>");
                }
            }
            Err(e) => out.push_str(&banner(false, &e.message)),
        }
        out.push_str(&format!(
            "<h2>Add or replace a rule</h2>\
<p>Saving with a folder that already has a rule replaces it. The folder must be inside your home.</p>\
<form class=\"login\" method=\"post\" action=\"/account/schemas\">{csrf_in}\
<label>Folder <input name=\"folder\" maxlength=\"512\" required placeholder=\"you/projects\"></label>\
<label>Stamp author field (optional; the server fills it with the writer's name) <input name=\"stamp_author\" maxlength=\"64\"></label>\
<label>Fields, one per line: <code>name | kind | required | values | default</code> (kind: text, date, bool or choice; required: yes or no; values: comma separated, for choice only)\
<textarea name=\"fields\" rows=\"5\"></textarea></label>\
<button type=\"submit\">Save rule</button></form>"
        ));
        out
    })
}

async fn page(State(state): State<Arc<AppState>>, peer: Peer, headers: HeaderMap) -> Response {
    run(move || match gate(&state, &headers, &peer, "/account/schemas") {
        Ok(who) => page_response(&state, &who, &headers, StatusCode::OK, Flash { note: None }),
        Err(r) => r,
    })
    .await
}

/// `name | kind | required | values | default` lines, as the spec `schema_ops` takes.
fn fields_from_form(s: &str) -> std::result::Result<Vec<Value>, String> {
    let mut out = Vec::new();
    for line in s.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let cols: Vec<&str> = line.split('|').map(str::trim).collect();
        if cols.len() < 2 || cols.len() > 5 {
            return Err(format!("each field line needs 2 to 5 columns separated by |: {line}"));
        }
        let required = match cols.get(2).copied().unwrap_or("") {
            "" | "no" | "false" => false,
            "yes" | "true" => true,
            other => return Err(format!("required must be yes or no, not '{other}'")),
        };
        let values: Vec<String> = cols.get(3).map(|v| v.split(',').map(str::trim).filter(|x| !x.is_empty()).map(str::to_string).collect()).unwrap_or_default();
        let mut f = Map::new();
        f.insert("name".into(), json!(cols[0]));
        f.insert("kind".into(), json!(cols[1]));
        f.insert("required".into(), json!(required));
        f.insert("values".into(), json!(values));
        if let Some(d) = cols.get(4).filter(|d| !d.is_empty()) {
            f.insert("default".into(), json!(d));
        }
        out.push(Value::Object(f));
    }
    Ok(out)
}

/// The form as the spec `schema_ops` takes.
fn spec_from_form(p: &Pairs) -> std::result::Result<Value, String> {
    let mut spec = Map::new();
    spec.insert("folder".into(), json!(field(p, "folder")));
    let stamp = field(p, "stamp_author");
    if !stamp.is_empty() {
        spec.insert("stamp_author".into(), json!(stamp));
    }
    spec.insert("fields".into(), Value::Array(fields_from_form(field(p, "fields"))?));
    Ok(Value::Object(spec))
}

async fn save_post(State(state): State<Arc<AppState>>, peer: Peer, headers: HeaderMap, body: Bytes) -> Response {
    run(move || {
        let (who, p) = match post_prelude(&state, &headers, &peer, &body, "/account/schemas", "note_schema.web_set") {
            Ok(x) => x,
            Err(r) => return r,
        };
        let r = spec_from_form(&p).and_then(|spec| schema_ops::save(state.store.data_dir(), &who.token, spec).map_err(|e| e.message.clone()));
        match r {
            Ok(_) => page_response(&state, &who, &headers, StatusCode::OK, Flash { note: Some((true, "Rule saved.".into())) }),
            Err(m) => page_response(&state, &who, &headers, StatusCode::BAD_REQUEST, Flash { note: Some((false, m)) }),
        }
    })
    .await
}

async fn remove_post(State(state): State<Arc<AppState>>, peer: Peer, headers: HeaderMap, body: Bytes) -> Response {
    run(move || {
        let (who, p) = match post_prelude(&state, &headers, &peer, &body, "/account/schemas/remove", "note_schema.web_remove") {
            Ok(x) => x,
            Err(r) => return r,
        };
        match schema_ops::remove(state.store.data_dir(), &who.token, field(&p, "folder")) {
            Ok(_) => page_response(&state, &who, &headers, StatusCode::OK, Flash { note: Some((true, "Rule removed.".into())) }),
            Err(e) => page_response(&state, &who, &headers, err_status(&e), Flash { note: Some((false, e.message.clone())) }),
        }
    })
    .await
}
