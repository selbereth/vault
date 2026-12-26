//! S35: the share dialog in the viewer, `/account/shares`.
//!
//! - `GET /account/shares[?path=...]`: the form "Share a file or folder" (path prefilled), the
//!   caller's own shares with a Revoke button, and the shares made to the caller.
//! - `POST /account/shares`: create a share. `POST /account/shares/revoke`: revoke one by id.
//!
//! No policy lives here: every call goes through `user_share_ops` with the logged-in session's
//! own token, so the owner-only, no-re-share and home rules are the ones the API and MCP use.
//! Rules: session needed (none: 303 to `/login`); every POST needs the double-submit CSRF field and
//! a matching `Origin` when the browser sends one; all dynamic text is escaped; errors are one plain
//! message. Access is `read` or `readwrite` for people on this server (federated and public stay read only). An administrator gets the same page as anyone: their own
//! shares only. A public link's secret is shown once, in the response to the POST that made it.

use std::sync::Arc;

use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::Response,
    routing::{get, post},
    Router,
};
use serde::Deserialize;
use serde_json::Value;

use crate::{
    access::offers,
    audit, auth,
    config::{Access as Level, Config, Token},
    error::VaultError,
    http::{AppState, Peer},
    render,
    user_share_ops,
    util::{self, now_secs},
    view::{self, esc, Access},
};

const BODY_LIMIT: usize = 16 * 1024;
const MAX_DAYS: u64 = 36_500;

/// Routes of the share dialog; merged into the router by `http.rs`.
pub fn routes() -> Router<Arc<AppState>> {
    let lim = DefaultBodyLimit::max(BODY_LIMIT);
    Router::new()
        .route("/account/shares", get(page).post(create_post).layer(lim.clone()))
        .route("/account/shares/revoke", post(revoke_post).layer(lim.clone()))
        .route("/account/shares/offer", post(offer_post).layer(lim.clone()))
        .route("/account/shares/trust", post(untrust_post).layer(lim))
}

pub(crate) type Pairs = Vec<(String, String)>;

pub(crate) fn field<'a>(p: &'a Pairs, k: &str) -> &'a str {
    p.iter().find(|(n, _)| n == k).map(|(_, v)| v.trim()).unwrap_or("")
}

pub(crate) struct Who {
    pub(crate) user: String,
    pub(crate) ip: String,
    pub(crate) token: Token,
}

pub(crate) fn redirect(to: &str) -> Response {
    view::respond(StatusCode::SEE_OTHER, String::new(), &[("location", to.to_string())])
}

pub(crate) fn plain(status: StatusCode, title: &str, msg: &str) -> Response {
    view::respond(status, view::text_page(title, msg), &[])
}

pub(crate) async fn run<F: FnOnce() -> Response + Send + 'static>(f: F) -> Response {
    tokio::task::spawn_blocking(f).await.unwrap_or_else(|_| plain(StatusCode::INTERNAL_SERVER_ERROR, "Error", "worker failed"))
}

pub(crate) fn login_redirect(uri: &str) -> Response {
    let next: String = uri.chars().filter(|c| c.is_ascii_alphanumeric() || "/-_.".contains(*c)).collect();
    redirect(&format!("/login?next={}", next.replace('/', "%2F")))
}

pub(crate) fn gate(state: &AppState, headers: &HeaderMap, peer: &Peer, uri: &str) -> std::result::Result<Who, Response> {
    let ip = state.client_ip(headers, peer.0);
    let Some(user) = auth::session_user(state, headers) else { return Err(login_redirect(uri)) };
    let cfg = state.config();
    let Some(token) = cfg.session_principal(&user) else { return Err(login_redirect(uri)) };
    Ok(Who { user, ip, token })
}

pub(crate) fn origin_ok(cfg: &Config, headers: &HeaderMap) -> bool {
    let Some(o) = headers.get(header::ORIGIN) else { return true };
    let Ok(o) = o.to_str() else { return false };
    let host = o.strip_prefix("https://").or_else(|| o.strip_prefix("http://")).unwrap_or("");
    if host.is_empty() || host.contains('/') {
        return false;
    }
    let same = |h: Option<&HeaderValue>| h.and_then(|v| v.to_str().ok()).is_some_and(|v| v.trim().eq_ignore_ascii_case(host));
    same(headers.get(header::HOST)) || same(headers.get("x-forwarded-host")) || cfg.peer_host.as_deref().is_some_and(|h| h.eq_ignore_ascii_case(host))
}

pub(crate) fn post_prelude(state: &AppState, headers: &HeaderMap, peer: &Peer, body: &[u8], uri: &str, action: &str) -> std::result::Result<(Who, Pairs), Response> {
    let who = gate(state, headers, peer, uri)?;
    let pairs: Pairs = match serde_urlencoded::from_bytes(body) {
        Ok(p) => p,
        Err(_) => return Err(plain(StatusCode::BAD_REQUEST, "Bad request", "The form could not be understood.")),
    };
    if !origin_ok(&state.config(), headers) || !auth::csrf_ok(headers, field(&pairs, "csrf")) {
        audit::record(&state.data_dir, &audit::Event { action, actor: &who.user, via: "session", path: None, result: "csrf_failed", ip: &who.ip });
        return Err(plain(StatusCode::FORBIDDEN, "Forbidden", "The form expired. Reload the page and try again."));
    }
    Ok((who, pairs))
}

pub(crate) fn banner(ok: bool, msg: &str) -> String {
    format!("<p class=\"{}\" role=\"{}\">{}</p>", if ok { "ok" } else { "error" }, if ok { "status" } else { "alert" }, esc(msg))
}

pub(crate) fn err_status(e: &VaultError) -> StatusCode {
    StatusCode::from_u16(e.status()).unwrap_or(StatusCode::BAD_REQUEST)
}

/// Date part of an RFC 3339 string, or the text itself.
fn day(v: &Value) -> String {
    v.as_str().map(|s| s.get(..10).unwrap_or(s).to_string()).unwrap_or_default()
}

/// A link that works when pasted elsewhere: absolute when the request names its host.
fn absolute(headers: &HeaderMap, url: &str) -> String {
    if url.starts_with("http://") || url.starts_with("https://") {
        return url.to_string();
    }
    match headers.get(header::HOST).and_then(|h| h.to_str().ok()).filter(|h| {
        !h.is_empty() && h.len() <= 255 && h.chars().all(|c| c.is_ascii_alphanumeric() || ".-:[]".contains(c))
    }) {
        Some(host) => format!("{}://{host}{url}", if util::is_https(headers) { "https" } else { "http" }),
        None => url.to_string(),
    }
}

#[derive(Default)]
struct Form {
    path: String,
    mode: String,
    with: String,
    days: String,
    access: String,
}

/// What to show above the tables: a message and, right after creating a public link, the link.
#[derive(Default)]
struct Flash {
    note: Option<(bool, String)>,
    link: Option<String>,
}

fn page_response(state: &AppState, who: &Who, headers: &HeaderMap, status: StatusCode, flash: Flash, form: &Form) -> Response {
    let cfg = state.config();
    let now = now_secs();
    let mine = user_share_ops::list_shares(&cfg, &state.store, &state.data_dir, &who.token, now);
    let theirs = user_share_ops::shared_with_me(&cfg, &state.store, &state.data_dir, &who.token, now);
    let access = Access::Session { token: who.token.clone(), user: who.user.clone() };
    view::page_with_csrf(state, headers, &access, status, "Shares", "/account/shares", |csrf| {
        let csrf_in = format!("<input type=\"hidden\" name=\"csrf\" value=\"{}\">", esc(csrf));
        let mut out = String::from("<h1>Shares</h1>");
        if let Some((ok, m)) = &flash.note {
            out.push_str(&banner(*ok, m));
        }
        if let Some(link) = &flash.link {
            out.push_str(&format!(
                "<div class=\"newtoken\"><h2>Public link</h2><p>Anyone with this link can read it. It is shown only now; copy it and keep it safe.</p>\
<input class=\"tokenbox\" readonly value=\"{l}\" aria-label=\"Public link\"></div>",
                l = esc(link)
            ));
        }
        let mode_user = if form.mode == "public" { "" } else { " selected" };
        let mode_pub = if form.mode == "public" { " selected" } else { "" };
        out.push_str(&format!(
            "<h2>Share a file or folder</h2>\
<form class=\"login\" method=\"post\" action=\"/account/shares\">{csrf_in}\
<label>Path in your home <input name=\"path\" value=\"{path}\" placeholder=\"{user}/folder-or-note.md\" required></label>\
<label>Share with <select name=\"mode\"><option value=\"user\"{mode_user}>A person (type the name below)</option>\
<option value=\"public\"{mode_pub}>Anyone with the link (public, read only)</option></select></label>\
<label>Person: a user name on this server, or name@host <input name=\"with\" value=\"{with}\" autocomplete=\"off\"></label>\
<label>Access <select name=\"access\"><option value=\"read\"{acc_r}>Read only</option><option value=\"readwrite\"{acc_w}>Read and write</option></select></label>\
<label>Expires after this many days (empty = never; people on this server have no expiry) <input name=\"days\" value=\"{days}\" inputmode=\"numeric\"></label>\
<button type=\"submit\">Share</button></form>\
<p class=\"muted\">Read and write lets that person change, add and delete notes inside the shared path (their changes count against your quota). They can never share it on. Public links are read only. Someone on another server has to accept before they see anything. You can only share paths in your own home.</p>",
            acc_r = if form.access == "readwrite" { "" } else { " selected" },
            acc_w = if form.access == "readwrite" { " selected" } else { "" },
            path = esc(&form.path),
            with = esc(&form.with),
            days = esc(&form.days),
            user = esc(&who.user),
        ));

        out.push_str("<h2>My shares</h2>");
        match &mine {
            Ok(v) => {
                let rows = v["shares"].as_array().cloned().unwrap_or_default();
                if rows.is_empty() {
                    out.push_str("<p class=\"muted\">You have not shared anything.</p>");
                } else {
                    out.push_str("<table class=\"tokens\"><thead><tr><th>Kind</th><th>Path</th><th>With</th><th>Access</th><th>Created</th><th>Expires</th><th>Status</th><th></th></tr></thead><tbody>");
                    for s in &rows {
                        let revoked = s["revoked"].as_bool().unwrap_or(false);
                        let expired = s["expired"].as_bool().unwrap_or(false);
                        let status = s["status"].as_str().unwrap_or(if revoked { "revoked" } else if expired { "expired" } else { "active" });
                        let id = s["id"].as_str().unwrap_or("");
                        let action = if revoked {
                            String::new()
                        } else {
                            format!(
                                "<form method=\"post\" action=\"/account/shares/revoke\">{csrf_in}<input type=\"hidden\" name=\"id\" value=\"{}\"><button type=\"submit\">Revoke</button></form>",
                                esc(id)
                            )
                        };
                        let exp = match day(&s["expires_at"]) {
                            d if d.is_empty() => "never".to_string(),
                            d => d,
                        };
                        out.push_str(&format!(
                            "<tr><td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                            esc(s["kind"].as_str().unwrap_or("")),
                            esc(s["path"].as_str().unwrap_or("")),
                            esc(s["with"].as_str().unwrap_or("")),
                            if s["access"] == "readwrite" { "read and write" } else { "read only" },
                            esc(&day(&s["created_at"])),
                            esc(&exp),
                            status,
                            action,
                        ));
                    }
                    out.push_str("</tbody></table>");
                }
            }
            Err(e) => out.push_str(&banner(false, &e.message)),
        }

        // Offers from other servers, and the senders that need no asking.
        let offered = offers::waiting(&state.data_dir, &who.user, now).unwrap_or_default();
        if !offered.is_empty() {
            out.push_str("<h2>Offers to you</h2><p class=\"muted\">Check the address: it is all that says who is offering. Nothing is added unless you accept.</p><table class=\"tokens\"><thead><tr><th>From</th><th>Path</th><th>Access</th><th></th></tr></thead><tbody>");
            for o in &offered {
                out.push_str(&format!(
                    "<tr><td>{from}</td><td><code>{path}</code></td><td>{level}</td><td><form method=\"post\" action=\"/account/shares/offer\">{csrf_in}<input type=\"hidden\" name=\"id\" value=\"{id}\">\
<label><input type=\"checkbox\" name=\"always\" value=\"1\"> Always accept from this person</label> \
<button type=\"submit\" name=\"decision\" value=\"accept\">Accept</button> <button type=\"submit\" name=\"decision\" value=\"reject\">Reject</button></form></td></tr>",
                    from = esc(&o.other),
                    path = esc(&o.path),
                    level = if o.level == Level::ReadWrite { "read and write" } else { "read only" },
                    id = esc(&o.id),
                ));
            }
            out.push_str("</tbody></table>");
        }
        let trusted = offers::trusted(&state.data_dir, &who.user).unwrap_or_default();
        if !trusted.is_empty() {
            out.push_str("<h2>Always accepted</h2><table class=\"tokens\"><tbody>");
            for f in &trusted {
                out.push_str(&format!(
                    "<tr><td>{f}</td><td><form method=\"post\" action=\"/account/shares/trust\">{csrf_in}<input type=\"hidden\" name=\"from\" value=\"{f}\"><button type=\"submit\">Ask me again</button></form></td></tr>",
                    f = esc(f)
                ));
            }
            out.push_str("</tbody></table>");
        }

        out.push_str("<h2>Shared with me</h2>");
        match &theirs {
            Ok(v) => {
                let rows = v["shared"].as_array().cloned().unwrap_or_default();
                if rows.is_empty() {
                    out.push_str("<p class=\"muted\">Nobody on this server has shared anything with you.</p>");
                } else {
                    out.push_str("<table class=\"tokens\"><thead><tr><th>Owner</th><th>Path</th><th>Access</th></tr></thead><tbody>");
                    for s in &rows {
                        let path = s["path"].as_str().unwrap_or("");
                        out.push_str(&format!(
                            "<tr><td>{}</td><td><a href=\"/view/@{}\">{}</a></td><td>{}</td></tr>",
                            esc(s["owner"].as_str().unwrap_or("")),
                            esc(&render::encode_path(path)),
                            esc(path),
                            if s["access"] == "readwrite" { "read and write" } else { "read only" },
                        ));
                    }
                    out.push_str("</tbody></table>");
                }
            }
            Err(e) => out.push_str(&banner(false, &e.message)),
        }
        out
    })
}

#[derive(Deserialize, Default)]
struct PageQuery {
    #[serde(default)]
    path: Option<String>,
}

async fn page(State(state): State<Arc<AppState>>, peer: Peer, headers: HeaderMap, Query(q): Query<PageQuery>) -> Response {
    run(move || match gate(&state, &headers, &peer, "/account/shares") {
        Ok(who) => {
            let form = Form { path: q.path.unwrap_or_default().chars().take(512).collect(), ..Form::default() };
            page_response(&state, &who, &headers, StatusCode::OK, Flash::default(), &form)
        }
        Err(r) => r,
    })
    .await
}

async fn create_post(State(state): State<Arc<AppState>>, peer: Peer, headers: HeaderMap, body: Bytes) -> Response {
    run(move || {
        let (who, p) = match post_prelude(&state, &headers, &peer, &body, "/account/shares", "share.web_create") {
            Ok(x) => x,
            Err(r) => return r,
        };
        let mut form = Form {
            path: field(&p, "path").to_string(),
            mode: field(&p, "mode").to_string(),
            with: field(&p, "with").to_string(),
            days: field(&p, "days").to_string(),
            access: field(&p, "access").to_string(),
        };
        let with = if form.mode == "public" { "public".to_string() } else { form.with.clone() };
        let days = if form.days.is_empty() {
            None
        } else {
            match form.days.parse::<u64>() {
                Ok(d) if (1..=MAX_DAYS).contains(&d) => Some(d),
                _ => {
                    let flash = Flash { note: Some((false, format!("Days must be a whole number from 1 to {MAX_DAYS}, or empty for no expiry."))), link: None };
                    return page_response(&state, &who, &headers, StatusCode::BAD_REQUEST, flash, &form);
                }
            }
        };
        let level = if form.access == "readwrite" { Level::ReadWrite } else { Level::Read };
        let cfg = state.config();
        match user_share_ops::share_with(&cfg, &state.store, &state.data_dir, &who.token, &form.path, &with, level, days, now_secs()) {
            Ok(v) => {
                let kind = v["kind"].as_str().unwrap_or("");
                let link = (kind == "public").then(|| v["url"].as_str().map(|u| absolute(&headers, u))).flatten();
                let msg = match kind {
                    "public" => "Public link created (read only).".to_string(),
                    "federated" if v["status"] != "accepted" => format!("Offered {} to {}. They see it once they accept.", v["path"].as_str().unwrap_or(""), v["with"].as_str().unwrap_or("")),
                    _ => format!(
                        "Shared {} with {} ({}).",
                        v["path"].as_str().unwrap_or(""),
                        v["with"].as_str().unwrap_or(""),
                        if v["access"] == "readwrite" { "read and write" } else { "read only" }
                    ),
                };
                form = Form::default();
                page_response(&state, &who, &headers, StatusCode::OK, Flash { note: Some((true, msg)), link }, &form)
            }
            Err(e) => page_response(&state, &who, &headers, err_status(&e), Flash { note: Some((false, e.message.clone())), link: None }, &form),
        }
    })
    .await
}

async fn revoke_post(State(state): State<Arc<AppState>>, peer: Peer, headers: HeaderMap, body: Bytes) -> Response {
    run(move || {
        let (who, p) = match post_prelude(&state, &headers, &peer, &body, "/account/shares/revoke", "share.web_revoke") {
            Ok(x) => x,
            Err(r) => return r,
        };
        let cfg = state.config();
        let id = field(&p, "id").to_string();
        let form = Form::default();
        match user_share_ops::revoke_share(&cfg, &state.store, &state.data_dir, &who.token, &id, now_secs()) {
            Ok(_) => page_response(&state, &who, &headers, StatusCode::OK, Flash { note: Some((true, "Share revoked.".into())), link: None }, &form),
            Err(e) => page_response(&state, &who, &headers, err_status(&e), Flash { note: Some((false, e.message.clone())), link: None }, &form),
        }
    })
    .await
}

async fn offer_post(State(state): State<Arc<AppState>>, peer: Peer, headers: HeaderMap, body: Bytes) -> Response {
    run(move || {
        let (who, p) = match post_prelude(&state, &headers, &peer, &body, "/account/shares/offer", "offer.web_answer") {
            Ok(x) => x,
            Err(r) => return r,
        };
        let accept = match field(&p, "decision") {
            "accept" => true,
            "reject" => false,
            _ => return plain(StatusCode::BAD_REQUEST, "Bad request", "Choose accept or reject."),
        };
        let form = Form::default();
        match offers::answer_blocking(&state.config(), &state.data_dir, &who.user, field(&p, "id"), accept, field(&p, "always") == "1", now_secs()) {
            Ok(v) => {
                let msg = match v["mount"].as_str() {
                    Some(m) => format!("Accepted. You will find it at {m}."),
                    None => "Rejected.".to_string(),
                };
                page_response(&state, &who, &headers, StatusCode::OK, Flash { note: Some((true, msg)), link: None }, &form)
            }
            Err(e) => page_response(&state, &who, &headers, err_status(&e), Flash { note: Some((false, e.message.clone())), link: None }, &form),
        }
    })
    .await
}

async fn untrust_post(State(state): State<Arc<AppState>>, peer: Peer, headers: HeaderMap, body: Bytes) -> Response {
    run(move || {
        let (who, p) = match post_prelude(&state, &headers, &peer, &body, "/account/shares/trust", "offer.web_trust") {
            Ok(x) => x,
            Err(r) => return r,
        };
        let form = Form::default();
        match offers::set_trusted(&state.data_dir, &who.user, field(&p, "from"), false) {
            Ok(()) => page_response(&state, &who, &headers, StatusCode::OK, Flash { note: Some((true, "You will be asked again.".into())), link: None }, &form),
            Err(e) => page_response(&state, &who, &headers, err_status(&e), Flash { note: Some((false, e.message.clone())), link: None }, &form),
        }
    })
    .await
}
