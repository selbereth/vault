//! Human viewer: `/view/<path>`, `/view` (root), `/search`, `/static/vault.css`,
//! and the HTML shell shared with the login page. Only signed-in note, folder and mount pages
//! carry the Refresh script, inline, allowed by its sha256 hash alone (`refresh_csp`).
//!
//! Who may look:
//! - A logged-in session sees what its user's grants cover (the same grants as tokens).
//! - A share link (`?share=shl_...`) sees exactly its target through `/view` and `?raw=1`.
//!   Folder listings are only shown inside the target, backlinks and search are off, and
//!   wikilinks resolve only inside the share.
//! - Anyone else is sent to `/login`. Paths outside the viewer's grants get 404, never 403,
//!   so existence is not leaked.
//!
//! Every page is `no-store` and carries the CSP and nosniff headers from `respond`.

use std::sync::Arc;

use axum::{
    body::Body,
    extract::{Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::{
    audit,
    auth::{self, CSRF_COOKIE},
    config::Token,
    http::{AppState, Peer},
    paths, render,
    share::{self, ShareRecord},
    store::{ListResult, ReadResult, SearchResult},
    util::{self, now_secs},
};

pub const CSP: &str = "default-src 'self'; script-src 'none'; style-src 'self'; img-src 'self'; \
base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'";

/// Response with the viewer's security headers. `extra` may repeat names (Set-Cookie).
pub fn respond_bytes(status: StatusCode, ctype: &str, body: Vec<u8>, extra: &[(&str, String)]) -> Response {
    respond_bytes_csp(status, ctype, body, extra, CSP)
}

fn respond_bytes_csp(status: StatusCode, ctype: &str, body: Vec<u8>, extra: &[(&str, String)], csp: &str) -> Response {
    let mut b = axum::http::Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, ctype)
        .header("x-content-type-options", "nosniff")
        .header("referrer-policy", "same-origin")
        .header(header::CACHE_CONTROL, "no-store")
        .header("content-security-policy", csp);
    for (k, v) in extra {
        if let Ok(val) = axum::http::HeaderValue::from_str(v) {
            b = b.header(*k, val);
        }
    }
    b.body(Body::from(body))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

pub fn respond(status: StatusCode, html: String, extra: &[(&str, String)]) -> Response {
    respond_bytes(status, "text/html; charset=utf-8", html.into_bytes(), extra)
}

pub fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

fn shell(title: &str, nav: &str, body: &str) -> String {
    shell_with_head(title, "", nav, body)
}

fn shell_with_head(title: &str, head_extra: &str, nav: &str, body: &str) -> String {
    shell_side(title, head_extra, nav, body, "")
}

fn shell_side(title: &str, head_extra: &str, nav: &str, body: &str, side: &str) -> String {
    let (open, close) = if side.is_empty() { ("", "") } else { ("<div class=\"layout\">", "</div>") };
    format!(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
<meta name=\"robots\" content=\"noindex\">\
<title>{title} - Vault</title>\
<link rel=\"stylesheet\" href=\"/static/vault.css\">{head_extra}</head>\
<body><header class=\"top\"><a class=\"brand\" href=\"/view/\">Vault</a>{nav}</header>\
{open}{side}<main>{body}</main>{close}</body></html>\n",
        title = esc(title),
        head_extra = head_extra,
    )
}

pub fn text_page(title: &str, message: &str) -> String {
    shell(title, "", &format!("<h1>{}</h1><p>{}</p>", esc(title), esc(message)))
}

/// The login form. `next` must already be validated by `auth::safe_next`.
pub fn login_html(next: &str, csrf: &str, error: Option<&str>) -> String {
    let err = error
        .map(|e| format!("<p class=\"error\" role=\"alert\">{}</p>", esc(e)))
        .unwrap_or_default();
    let body = format!(
        "<h1>Log in</h1>{err}<form class=\"login\" method=\"post\" action=\"/login\">\
<input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
<input type=\"hidden\" name=\"next\" value=\"{next}\">\
<label>User <input name=\"username\" autocomplete=\"username\" required autofocus></label>\
<label>Password <input name=\"password\" type=\"password\" autocomplete=\"current-password\" required></label>\
<button type=\"submit\">Log in</button></form>",
        csrf = esc(csrf),
        next = esc(next),
    );
    shell("Log in", "", &body)
}

/// The account page: change own password. `message` is `(ok, text)`.
pub(crate) fn account_response(state: &AppState, headers: &HeaderMap, user: &str, status: StatusCode, message: Option<(bool, &str)>, top_html: &str) -> Response {
    let (csrf, set_cookie) = csrf_for(headers, util::is_https(headers));
    let note = message
        .map(|(ok, m)| format!("<p class=\"{}\" role=\"{}\">{}</p>", if ok { "ok" } else { "error" }, if ok { "status" } else { "alert" }, esc(m)))
        .unwrap_or_default();
    let body = format!(
        "<h1>Account</h1><p class=\"muted\">Logged in as {user}.</p>{top_html}{note}<h2>Change password</h2>\
<form class=\"login\" method=\"post\" action=\"/account/password\">\
<input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
<label>Current password <input name=\"current_password\" type=\"password\" autocomplete=\"current-password\" required></label>\
<label>New password (at least {min} characters) <input name=\"new_password\" type=\"password\" autocomplete=\"new-password\" minlength=\"{min}\" required></label>\
<label>New password again <input name=\"confirm_password\" type=\"password\" autocomplete=\"new-password\" minlength=\"{min}\" required></label>\
<button type=\"submit\">Change password</button></form>\
<p class=\"muted\">Your other logins end when you change it. Agent tokens are not affected.</p>{tokens}",
        user = esc(user),
        tokens = crate::webtokens::section_html(&state.config(), user, &csrf),
        csrf = esc(&csrf),
        min = auth::MIN_PASSWORD_LEN,
    );
    let token = state.config().session_principal(user).unwrap_or(crate::config::Token { label: format!("session:{user}"), user: user.to_string(), sha256: String::new(), grants: Vec::new(), private: Default::default() });
    crate::admin_view::note_role(&state.config(), user);
    crate::access::view::note_pending(&state.data_dir, &state.config(), user);
    let access = Access::Session { token, user: user.to_string() };
    let side = account_side(state, user, "/account");
    let html = shell_side("Account", "", &nav_for(&access, &csrf), &body, &side);
    let mut extra = Vec::new();
    if let Some(c) = set_cookie {
        extra.push(("set-cookie", c));
    }
    respond(status, html, &extra)
}

#[derive(Deserialize, Default)]
pub struct AccountQuery {
    #[serde(default)]
    pub changed: Option<String>,
    #[serde(default)]
    pub revoked: Option<String>,
}

/// `GET /account`: session users only.
pub async fn account_page(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<AccountQuery>,
) -> Response {
    blocking(move || match auth::session_user(&state, &headers) {
        Some(user) => {
            let msg = if q.changed.is_some() {
                Some((true, "Password changed."))
            } else {
                q.revoked.is_some().then_some((true, "Token revoked."))
            };
            account_response(&state, &headers, &user, StatusCode::OK, msg, "")
        }
        None => {
            let mut resp = respond(StatusCode::SEE_OTHER, String::new(), &[]);
            resp.headers_mut().insert(header::LOCATION, header::HeaderValue::from_static("/login?next=%2Faccount"));
            resp
        }
    })
    .await
}

/// Who is looking, and what they may see. `pub(crate)` for `peer::viewer` (F13).
pub(crate) enum Access {
    Session { token: Token, user: String },
    Share { token: Token, rec: ShareRecord, secret: String },
}

enum Denied {
    /// No session and no share link: send the browser to the login page.
    Login,
    /// A share link that is unknown, expired, revoked, or whose creator is gone.
    NotFound,
}

impl Access {
    fn token(&self) -> &Token {
        match self {
            Access::Session { token, .. } | Access::Share { token, .. } => token,
        }
    }

    /// `?share=...` for links inside the page, so navigation keeps the share.
    fn link_suffix(&self) -> String {
        match self {
            Access::Session { .. } => String::new(),
            Access::Share { secret, .. } => format!("?share={secret}"),
        }
    }
}

fn identify(state: &AppState, headers: &HeaderMap, share_param: Option<&str>, ip: &str, path: &str) -> std::result::Result<Access, Denied> {
    if let Some(secret) = share_param.filter(|s| !s.is_empty()) {
        let shares = share::load_cached(&state.data_dir).unwrap_or_default();
        // Checked against the creator's CURRENT grants on every use (never cached), so a link
        // dies the moment its creator, its creating token, or the creator's read access to
        // the target goes away, expiry or not.
        let cfg = state.config();
        let found = share::find_active(&shares, secret, now_secs()).and_then(|rec| {
            // F13: a link made by a peer user (`name@host`) is judged by that user's grants on
            // this server; local users cannot contain `@`.
            let principal = if rec.created_by.contains('@') {
                crate::peer::viewer::peer_share_principal(state, &rec)
            } else {
                share::principal(&rec, &cfg)
            };
            principal.map(|token| (rec, token))
        });
        return match found {
            Some((rec, token)) => Ok(Access::Share {
                token,
                secret: secret.to_string(),
                rec,
            }),
            None => {
                audit::record(
                    &state.data_dir,
                    &audit::Event { action: "share.use", actor: "-", via: "anonymous", path: Some(path), result: "invalid", ip },
                );
                state.web_gate.failed(ip);
                Err(Denied::NotFound)
            }
        };
    }
    let user = auth::session_user(state, headers).ok_or(Denied::Login)?;
    let token = state.config().session_principal(&user).ok_or(Denied::Login)?;
    crate::admin_view::note_role(&state.config(), &user);
    crate::access::view::note_pending(&state.data_dir, &state.config(), &user);
    Ok(Access::Session { token, user })
}

/// `GET /` (and HEAD): a live session goes to the viewer's landing page, anyone else to the
/// login page. Fixed targets only (no query is read, nothing is reflected), and the answer
/// does not depend on whether any user exists.
pub async fn root_redirect(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let target = blocking_value(move || {
        let live = auth::session_user(&state, &headers).and_then(|u| state.config().session_principal(&u)).is_some();
        if live { "/view/" } else { "/login" }
    })
    .await;
    let mut resp = respond(StatusCode::SEE_OTHER, String::new(), &[]);
    resp.headers_mut().insert(header::LOCATION, header::HeaderValue::from_static(target));
    resp
}

async fn blocking_value<F: FnOnce() -> &'static str + Send + 'static>(f: F) -> &'static str {
    tokio::task::spawn_blocking(f).await.unwrap_or("/login")
}

fn login_redirect(path: &str) -> Response {
    let next = format!("/view/{path}");
    let loc = format!("/login?next={}", render::encode_path(&next).replace('?', "%3F"));
    let mut resp = respond(StatusCode::SEE_OTHER, String::new(), &[]);
    resp.headers_mut().insert(header::LOCATION, loc.parse().unwrap_or_else(|_| header::HeaderValue::from_static("/login")));
    resp
}

pub(crate) fn not_found() -> Response {
    respond(StatusCode::NOT_FOUND, text_page("Not found", "No such note or folder."), &[])
}

#[derive(Deserialize, Default)]
pub struct ViewQuery {
    #[serde(default)]
    pub raw: Option<String>,
    #[serde(default)]
    pub share: Option<String>,
}

#[derive(Deserialize, Default)]
pub struct SearchQuery {
    #[serde(default)]
    pub q: Option<String>,
}

/// `GET /view` (root listing).
pub async fn view_root(
    State(state): State<Arc<AppState>>,
    peer: Peer,
    headers: HeaderMap,
    Query(q): Query<ViewQuery>,
) -> Response {
    let ip = state.client_ip(&headers, peer.0);
    blocking(move || render_path(&state, &headers, &ip, "", &q)).await
}

/// `GET /view/<path>`.
pub async fn view_path(
    State(state): State<Arc<AppState>>,
    Path(path): Path<String>,
    peer: Peer,
    headers: HeaderMap,
    Query(q): Query<ViewQuery>,
) -> Response {
    let ip = state.client_ip(&headers, peer.0);
    blocking(move || render_path(&state, &headers, &ip, &path, &q)).await
}

async fn blocking<F: FnOnce() -> Response + Send + 'static>(f: F) -> Response {
    match tokio::task::spawn_blocking(f).await {
        Ok(r) => r,
        Err(_) => respond(StatusCode::INTERNAL_SERVER_ERROR, text_page("Error", "worker failed"), &[]),
    }
}

fn render_path(state: &AppState, headers: &HeaderMap, ip: &str, raw_path: &str, q: &ViewQuery) -> Response {
    let rel_req = raw_path.trim_start_matches('/');
    let access = match identify(state, headers, q.share.as_deref(), ip, rel_req) {
        Ok(a) => a,
        Err(Denied::Login) => return login_redirect(rel_req),
        Err(Denied::NotFound) => return not_found(),
    };
    // S17: `/view/@<local user>/...` is that user's shared paths, read only. A local user always
    // wins over a peer alias; anything else starting with `@` goes to the peer layer (F13).
    if rel_req.starts_with('@') {
        let Some((owner, rest)) = local_mount(state, &access, rel_req) else {
            return crate::peer::viewer::render_mount(state, headers, &access, rel_req, q);
        };
        let Access::Session { token, user } = &access else { return not_found() };
        let Ok(shared) = state.store.with_shares(&state.config(), token, now_secs()) else { return not_found() };
        let access = Access::Session { token: shared, user: user.clone() };
        let store_rel = if rest.is_empty() { format!("{owner}/") } else { format!("{owner}/{rest}") };
        let resp = render_store_path(state, headers, ip, &store_rel, &access, q);
        return mount_links(resp, &owner);
    }
    render_store_path(state, headers, ip, rel_req, &access, q)
}

/// `Some((canonical owner, rest))` when `rel_req` is `@x/rest` for a session viewer and `x` is a
/// local user (ASCII case ignored). Share links never use mounts.
fn local_mount(state: &AppState, access: &Access, rel_req: &str) -> Option<(String, String)> {
    if !matches!(access, Access::Session { .. }) {
        return None;
    }
    let (first, rest) = rel_req.split_once('/').unwrap_or((rel_req, ""));
    let name = first.strip_prefix('@')?;
    let cfg = state.config();
    let owner = cfg.users.iter().find(|u| u.name.eq_ignore_ascii_case(name))?.name.clone();
    Some((owner, rest.to_string()))
}

/// Point the page's links back into the mount: `/view/<owner>/..` becomes `/view/@<owner>/..`.
fn mount_links(resp: Response, owner: &str) -> Response {
    let (parts, body) = resp.into_parts();
    let is_html = parts.headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).is_some_and(|v| v.starts_with("text/html"));
    if !is_html {
        return Response::from_parts(parts, body);
    }
    let Ok(handle) = tokio::runtime::Handle::try_current() else { return not_found() };
    let Ok(bytes) = handle.block_on(axum::body::to_bytes(body, 64 * 1024 * 1024)) else { return not_found() };
    let mut html = String::from_utf8_lossy(&bytes).into_owned();
    let enc = render::encode_path(owner);
    for tail in ["/", "\"", "?"] {
        html = html.replace(&format!("\"/view/{enc}{tail}"), &format!("\"/view/@{enc}{tail}"));
    }
    let mut parts = parts;
    parts.headers.remove(header::CONTENT_LENGTH);
    Response::from_parts(parts, Body::from(html))
}

/// Bytes of a shared single file. Images (not SVG), PDF and plain text show inline; anything
/// else is a download. Always `nosniff`, read only.
fn file_response(rel: &str, bytes: Vec<u8>) -> Response {
    let name = rel.rsplit('/').next().unwrap_or("file");
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    let (ctype, inline) = match ext.as_str() {
        "png" => ("image/png", true),
        "jpg" | "jpeg" => ("image/jpeg", true),
        "gif" => ("image/gif", true),
        "webp" => ("image/webp", true),
        "pdf" => ("application/pdf", true),
        "txt" | "log" | "csv" => ("text/plain; charset=utf-8", true),
        _ => ("application/octet-stream", false),
    };
    let safe: String = name.chars().map(|c| if c.is_ascii_alphanumeric() || "._- ".contains(c) { c } else { '_' }).collect();
    let disp = format!("{}; filename=\"{safe}\"", if inline { "inline" } else { "attachment" });
    respond_bytes(StatusCode::OK, ctype, bytes, &[("content-disposition", disp)])
}

fn render_store_path(state: &AppState, headers: &HeaderMap, ip: &str, rel_req: &str, access: &Access, q: &ViewQuery) -> Response {
    let Ok(norm) = paths::normalize(rel_req) else { return not_found() };
    let is_dir = rel_req.is_empty() || rel_req.ends_with('/');
    if let Access::Share { rec, .. } = &access {
        if !paths::covers(&rec.target, &norm) {
            return not_found();
        }
        audit::record(
            &state.data_dir,
            &audit::Event {
                action: "share.use",
                actor: &rec.created_by,
                via: &format!("share:{}", rec.id),
                path: Some(&access.token().private.redact(&norm)),
                result: "ok",
                ip,
            },
        );
    }
    let raw = matches!(q.raw.as_deref(), Some("1") | Some("true"));
    let store = &state.store;
    let token = access.token();

    if is_dir {
        if raw {
            return not_found();
        }
        return match store.list(token, &norm) {
            Ok(list) => folder_page(state, headers, access, &list),
            Err(_) => not_found(),
        };
    }

    // S45: a share link to a single non-.md file serves its bytes (and only that file: the
    // `covers` check above already refuses every sibling).
    if let Access::Share { rec, .. } = access {
        if rec.kind == "file" && rec.target == norm {
            return match store.read_file_bytes(token, &norm) {
                Ok(bytes) => file_response(&norm, bytes),
                Err(_) => not_found(),
            };
        }
    }

    if raw {
        return match store.read(token, &norm) {
            Ok(r) => respond_bytes(StatusCode::OK, "text/plain; charset=utf-8", r.content.into_bytes(), &[]),
            Err(_) => not_found(),
        };
    }
    match store.read(token, &norm) {
        Ok(r) => note_page(state, headers, access, &r),
        Err(e) if matches!(e.kind, crate::error::Kind::NotFound | crate::error::Kind::Forbidden) => {
            match store.list(token, &norm) {
                Ok(list) => folder_page(state, headers, access, &list),
                Err(_) => not_found(),
            }
        }
        Err(e) => respond(StatusCode::BAD_REQUEST, text_page("Cannot show this note", &e.message), &[]),
    }
}

/// CSRF token for the page's logout form, plus a Set-Cookie when the browser has none yet.
fn csrf_for(headers: &HeaderMap, secure: bool) -> (String, Option<String>) {
    match util::cookie_value(headers, CSRF_COOKIE).filter(|v| !v.is_empty()) {
        Some(t) => (t, None),
        None => {
            let t = util::b64url(&util::random_bytes::<24>());
            let c = format!(
                "{CSRF_COOKIE}={t}; Path=/; HttpOnly; SameSite=Strict; Max-Age=86400{}",
                if secure { "; Secure" } else { "" }
            );
            (t, Some(c))
        }
    }
}

/// Header markup of the Refresh button. Hidden until the script shows it, so a browser without
/// scripts never sees a button that does nothing.
const REFRESH_UI: &str = "<span class=\"refresh-wrap\"><button type=\"button\" class=\"refresh\" data-refresh hidden>Refresh</button>\
<span id=\"refresh-status\" class=\"refresh-status\" role=\"status\" aria-live=\"polite\"></span></span>";

/// The viewer CSP for a page that carries `REFRESH_JS` inline: that one script, by hash, and no other.
pub fn refresh_csp() -> String {
    let hash = STANDARD.encode(Sha256::digest(REFRESH_JS.as_bytes()));
    CSP.replace("script-src 'none'", &format!("script-src 'sha256-{hash}'"))
}

/// Inline script for the Refresh button, placed at the end of the body (after the button exists).
/// Not served as a file: the CSP allows it by hash only.
/// It re-fetches the current URL and swaps in the `<main>` and sidebar.
pub const REFRESH_JS: &str = r##"(function () {
  "use strict";
  var btn = document.querySelector("[data-refresh]");
  var out = document.getElementById("refresh-status");
  var main = document.querySelector("main");
  if (!btn || !out || !main) return;
  btn.hidden = false;
  var busy = false;

  function say(text, kind, link) {
    out.textContent = text;
    if (link) {
      var a = document.createElement("a");
      a.href = link.href;
      a.textContent = link.text;
      out.appendChild(document.createTextNode(" "));
      out.appendChild(a);
    }
    out.className = "refresh-status" + (kind ? " " + kind : "");
  }
  function clock() {
    return new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  }
  function keyOf(d) {
    var a = d.querySelector("summary a");
    var s = d.querySelector("summary");
    return a ? a.getAttribute("href") : (s ? s.textContent : "");
  }
  // Content without folder open state, so a folder the user opened or closed is not "changed".
  function contentOf(el) {
    if (!el) return "";
    var c = el.cloneNode(true);
    c.querySelectorAll("details").forEach(function (d) { d.removeAttribute("open"); });
    return c.innerHTML;
  }
  // Fields with text or choices the user has not saved. Their page must not be replaced.
  function unsavedCount() {
    var n = 0;
    main.querySelectorAll("input, textarea, select").forEach(function (el) {
      if (el.tagName === "SELECT") {
        Array.prototype.forEach.call(el.options, function (o) { if (o.selected !== o.defaultSelected) n++; });
      } else if (el.type === "checkbox" || el.type === "radio") {
        if (el.checked !== el.defaultChecked) n++;
      } else if (el.type !== "hidden" && el.type !== "submit" && el.type !== "button" && el.value !== el.defaultValue) {
        n++;
      }
    });
    return n;
  }

  function refresh() {
    if (busy) return;
    if (unsavedCount() > 0) {
      say("You have unsaved text on this page, so it was not refreshed. Copy it, then refresh again.", "error");
      return;
    }
    busy = true;
    btn.disabled = true;
    say("Checking for changes...", "");
    var startUrl = location.href;
    var startPath = location.pathname;
    var x = window.scrollX, y = window.scrollY;
    var oldSide = document.querySelector("nav.side");
    var oldMainContent = contentOf(main);
    var oldSideContent = contentOf(oldSide);
    var open = {};
    if (oldSide) {
      oldSide.querySelectorAll("details").forEach(function (d) { open[keyOf(d)] = d.open; });
    }

    fetch(startUrl, { cache: "no-store", credentials: "same-origin", headers: { Accept: "text/html" } })
      .then(function (res) {
        var landed = new URL(res.url || startUrl, location.href).pathname;
        if (landed === "/login" && startPath !== "/login") throw { kind: "login" };
        if (res.status === 404) throw { kind: "gone" };
        if (!res.ok) throw { kind: "http", status: res.status };
        return res.text();
      })
      .then(function (html) {
        var doc = new DOMParser().parseFromString(html, "text/html");
        var newMain = doc.querySelector("main");
        if (!newMain) throw { kind: "http", status: 0 };
        var newSide = doc.querySelector("nav.side");
        if (!!newSide !== !!oldSide) {
          // The sidebar appeared or vanished, so the page layout changed. Reload to show it.
          say("The folder list changed shape, so the page is reloading.", "");
          location.reload();
          return;
        }
        var mainChanged = contentOf(newMain) !== oldMainContent;
        var sideChanged = contentOf(newSide) !== oldSideContent;
        if (mainChanged) main.innerHTML = newMain.innerHTML;
        if (sideChanged && newSide) {
          newSide.querySelectorAll("details").forEach(function (d) {
            var k = keyOf(d);
            if (Object.prototype.hasOwnProperty.call(open, k)) d.open = open[k];
          });
          oldSide.replaceWith(newSide);
        }
        if (doc.title) document.title = doc.title;
        window.scrollTo(x, y);
        if (mainChanged || sideChanged) {
          say("Changes found and loaded (checked " + clock() + ").", "ok");
        } else {
          say("No changes (checked " + clock() + ").", "");
        }
      })
      .catch(function (e) {
        if (e && e.kind === "login") {
          say("Your sign-in has expired, so the page was not refreshed.", "error",
            { href: "/login?next=" + startPath, text: "Log in again" });
        } else if (e && e.kind === "gone") {
          say("This note or folder no longer exists (deleted or moved, or you no longer have access). The page is unchanged.", "error");
        } else if (e && e.kind === "http") {
          say("Could not refresh (the server answered " + e.status + "). The page is unchanged.", "error");
        } else {
          say("Could not reach the server. The page is unchanged.", "error");
        }
      })
      .then(function () {
        busy = false;
        btn.disabled = false;
      });
  }

  btn.addEventListener("click", refresh);
})();
"##;

/// A viewer page (note, folder or mounted folder): the shell and the sidebar. A signed-in page also
/// gets the Refresh button and its inline script (hash-allowed); share-link pages get neither and
/// keep `script-src 'none'`.
pub(crate) fn viewer_response(headers: &HeaderMap, access: &Access, title: &str, head_extra: &str, body: &str, side: &str) -> Response {
    let (csrf, set_cookie) = csrf_for(headers, util::is_https(headers));
    let live = matches!(access, Access::Session { .. });
    let nav = if live { format!("{REFRESH_UI}{}", nav_for(access, &csrf)) } else { nav_for(access, &csrf) };
    let mut html = shell_side(title, head_extra, &nav, body, side);
    let csp = if live {
        if let Some(at) = html.rfind("</body>") {
            html.insert_str(at, &format!("<script>{REFRESH_JS}</script>"));
        }
        refresh_csp()
    } else {
        CSP.to_string()
    };
    let mut extra = Vec::new();
    if let Some(c) = set_cookie {
        extra.push(("set-cookie", c));
    }
    respond_bytes_csp(StatusCode::OK, "text/html; charset=utf-8", html.into_bytes(), &extra, &csp)
}

fn nav_for(access: &Access, csrf: &str) -> String {
    match access {
        Access::Session { user, .. } => format!(
            "<form class=\"search\" method=\"get\" action=\"/search\"><input name=\"q\" type=\"search\" placeholder=\"Search\" aria-label=\"Search\"></form>\
{admin}{pending}<a class=\"who\" href=\"/account\">{}</a>\
<form method=\"post\" action=\"/logout\" class=\"logout\"><input type=\"hidden\" name=\"csrf\" value=\"{}\"><button type=\"submit\">Log out</button></form>",
            esc(user),
            esc(csrf),
            admin = crate::admin_view::nav_link(user),
            pending = crate::access::view::nav_link(user),
        ),
        Access::Share { .. } => "<span class=\"who\">Shared view (read only)</span>".to_string(),
    }
}

/// The account sidebar: every user setting page the user can use (admin entries only for admins),
/// `current` marked, and a link back to the notes. Replaces the folder tree on account pages.
pub(crate) fn account_side(state: &AppState, user: &str, current: &str) -> String {
    let admin = state.config().user(user).is_some_and(|u| u.is_active() && u.role == crate::config::Role::Admin);
    let mut items: Vec<(&str, &str)> = vec![
        ("/account", "Password and agent tokens"),
        ("/account/shares", "Shares"),
        ("/account/hooks", "Hooks and secrets"),
        ("/account/schemas", "Note rules"),
        ("/account/access", "Ask another server for access"),
        ("/access", "Requests to you"),
    ];
    if admin {
        items.push(("/admin/users", "Users"));
    }
    let links: String = items
        .iter()
        .map(|(href, label)| {
            let cur = if *href == current { " aria-current=\"page\"" } else { "" };
            format!("<li><a href=\"{href}\"{cur}>{label}</a></li>")
        })
        .collect();
    format!(
        "<aside class=\"side\"><nav class=\"account-nav\" aria-label=\"Account\"><p><a href=\"/view/\">← Back to notes</a></p>\
<h2>Account</h2><ul>{links}</ul></nav></aside>"
    )
}

/// A page with the viewer shell, the account sidebar (`current` is the section's path) and a form
/// token (`body` gets the token that the page's forms must carry). `status` is the response status.
pub(crate) fn page_with_csrf(state: &AppState, headers: &HeaderMap, access: &Access, status: StatusCode, title: &str, current: &str, body: impl FnOnce(&str) -> String) -> Response {
    let (csrf, set_cookie) = csrf_for(headers, util::is_https(headers));
    let body = body(&csrf);
    let side = match access {
        Access::Session { user, .. } => account_side(state, user, current),
        Access::Share { .. } => String::new(),
    };
    let html = shell_side(title, "", &nav_for(access, &csrf), &body, &side);
    let mut extra = Vec::new();
    if let Some(c) = set_cookie {
        extra.push(("set-cookie", c));
    }
    respond(status, html, &extra)
}

pub(crate) fn page_response(headers: &HeaderMap, access: &Access, title: &str, body: &str) -> Response {
    page_response_with_head(headers, access, title, "", body)
}

fn page_response_with_head(headers: &HeaderMap, access: &Access, title: &str, head_extra: &str, body: &str) -> Response {
    page_response_side(headers, access, title, head_extra, body, "")
}

/// Like `page_response_with_head`, with a sidebar (already-built HTML, empty for none).
pub(crate) fn page_response_side(headers: &HeaderMap, access: &Access, title: &str, head_extra: &str, body: &str, side: &str) -> Response {
    let (csrf, set_cookie) = csrf_for(headers, util::is_https(headers));
    let html = shell_side(title, head_extra, &nav_for(access, &csrf), body, side);
    let mut extra = Vec::new();
    if let Some(c) = set_cookie {
        extra.push(("set-cookie", c));
    }
    respond(StatusCode::OK, html, &extra)
}

fn breadcrumbs(norm: &str, suffix: &str) -> String {
    let mut out = format!("<a href=\"/view/{suffix_q}\">root</a>", suffix_q = suffix);
    let mut acc = String::new();
    let parts: Vec<&str> = norm.split('/').filter(|p| !p.is_empty()).collect();
    for (i, p) in parts.iter().enumerate() {
        if !acc.is_empty() {
            acc.push('/');
        }
        acc.push_str(p);
        let last = i + 1 == parts.len();
        let href = if last && !norm.ends_with('/') {
            format!("/view/{}{suffix}", render::encode_path(&acc))
        } else {
            format!("/view/{}/{suffix}", render::encode_path(&acc))
        };
        out.push_str(&format!(" / <a href=\"{}\">{}</a>", esc(&href), esc(p)));
    }
    format!("<nav class=\"crumbs\">{out}</nav>")
}

fn folder_page(state: &AppState, headers: &HeaderMap, access: &Access, list: &ListResult) -> Response {
    let suffix = access.link_suffix();
    let mut rows = String::new();
    for e in &list.entries {
        let (href, label) = if e.kind == "dir" {
            (format!("/view/{}/{}", render::encode_path(&e.path), suffix), format!("{}/", e.name))
        } else {
            (format!("/view/{}{}", render::encode_path(&e.path), suffix), e.name.clone())
        };
        rows.push_str(&format!("<li><a href=\"{}\">{}</a></li>", esc(&href), esc(&label)));
    }
    if rows.is_empty() {
        rows.push_str("<li class=\"muted\">Nothing here yet.</li>");
    }
    let title = if list.folder.is_empty() { "Notes".to_string() } else { list.folder.clone() };
    let body = format!(
        "{crumbs}<h1>{title}</h1>{share}<ul class=\"listing\">{rows}</ul>",
        crumbs = breadcrumbs(&list.folder, &suffix),
        share = match share_link(state, access, &list.folder).strip_prefix(" · ") {
            Some(l) if !list.folder.is_empty() => format!("<p>{l}</p>"),
            _ => String::new(),
        },
        title = esc(&title),
    );
    let side = sidebar(state, access, &list.folder);
    viewer_response(headers, access, &title, "", &body, &side)
}

/// " · Share" link to the share dialog, only for a signed-in user looking at a path in their own home.
fn share_link(state: &AppState, access: &Access, path: &str) -> String {
    let Access::Session { user, .. } = access else { return String::new() };
    let cfg = state.config();
    if crate::config::home_owner(&cfg, path).is_some_and(|o| o.eq_ignore_ascii_case(user)) {
        format!(" · <a class=\"raw\" href=\"/account/shares?path={}\">Share</a>", render::encode_path(path))
    } else {
        String::new()
    }
}

fn note_page(state: &AppState, headers: &HeaderMap, access: &Access, r: &ReadResult) -> Response {
    let suffix = access.link_suffix();
    let token = access.token();
    let index = match state.store.visible_index(token) {
        Ok(i) => i,
        Err(_) => return respond(StatusCode::INTERNAL_SERVER_ERROR, text_page("Error", "cannot load links"), &[]),
    };
    let resolver = |target: &str| {
        let c = index.resolve(target);
        if c.len() == 1 {
            render::WikiTarget::Found(c[0].clone())
        } else {
            render::WikiTarget::Missing
        }
    };
    let body_html = render::markdown(&r.body, &resolver, &suffix);

    let mut fm = String::new();
    if !r.frontmatter.is_empty() {
        fm.push_str("<table class=\"frontmatter\">");
        for (k, v) in &r.frontmatter {
            fm.push_str(&format!("<tr><th>{}</th><td>{}</td></tr>", esc(k), esc(v)));
        }
        fm.push_str("</table>");
    }

    let mut backlinks = String::new();
    if let Access::Session { .. } = access {
        if let Ok(bl) = state.store.backlinks(token, &r.path) {
            if !bl.backlinks.is_empty() {
                backlinks.push_str("<aside class=\"backlinks\"><h2>Linked from</h2><ul>");
                for b in &bl.backlinks {
                    backlinks.push_str(&format!(
                        "<li><a href=\"/view/{}\">{}</a>{}</li>",
                        esc(&render::encode_path(&b.path)),
                        esc(&b.path),
                        if b.ambiguous { " <span class=\"muted\">(ambiguous name)</span>" } else { "" }
                    ));
                }
                backlinks.push_str("</ul></aside>");
            }
        }
    }

    let title = r
        .frontmatter
        .get("title")
        .cloned()
        .unwrap_or_else(|| r.path.rsplit('/').next().unwrap_or(&r.path).trim_end_matches(".md").to_string());
    let raw_href = format!("/view/{}?raw=1{}", render::encode_path(&r.path), suffix.replacen('?', "&", 1));
    // Absolute when the request names its host, so an agent that is pasted this page can reuse it.
    let agent_url = match headers.get(header::HOST).and_then(|h| h.to_str().ok()).filter(|h| {
        !h.is_empty() && h.len() <= 255 && h.chars().all(|c| c.is_ascii_alphanumeric() || ".-:[]".contains(c))
    }) {
        Some(host) => format!("{}://{host}{raw_href}", if util::is_https(headers) { "https" } else { "http" }),
        None => raw_href.clone(),
    };
    let head_extra = format!(
        "<link rel=\"alternate\" type=\"text/markdown\" href=\"{}\">",
        esc(&agent_url)
    );
    // The server's record, not anything written in the note. Not shown on public share links.
    let edited = match (&r.edit.last_edited_by, access) {
        (Some(by), Access::Session { .. }) => format!(
            "<p class=\"muted last-edit\">Last changed by <strong>{}</strong>{}</p>",
            esc(by),
            r.edit.last_edited_at.as_deref().map(|t| format!(" at {}", esc(t))).unwrap_or_default(),
        ),
        _ => String::new(),
    };
    let body = format!(
        "{crumbs}<article class=\"note\"><div class=\"note-head\"><h1>{title}</h1>\
<span><a class=\"raw\" href=\"{raw}\">raw</a>{share}</span></div>{edited}{fm}<div class=\"md\">{body_html}</div></article>\
<p class=\"agent-hint muted\">Agents: raw markdown at {agent}</p>{backlinks}",
        agent = esc(&agent_url),
        crumbs = breadcrumbs(
            r.path.rsplit_once('/').map(|(d, _)| d).unwrap_or(""),
            &suffix
        ),
        title = esc(&title),
        raw = esc(&raw_href),
        share = share_link(state, access, &r.path),
    );
    let side = sidebar(state, access, &r.path);
    viewer_response(headers, access, &title, &head_extra, &body, &side)
}

/// Most entries (folders and notes) the sidebar tree shows; the rest sit behind "more..." links.
pub const SIDEBAR_MAX_ENTRIES: usize = 2000;

/// The sidebar folder tree for a signed-in user: only what `Store::list` returns for the user's
/// grants (so ungranted, hidden and trash folders never appear). Empty for share links, for a
/// user with no grants, and for any failure. `current` is the open note or folder path.
pub(crate) fn sidebar(state: &AppState, access: &Access, current: &str) -> String {
    sidebar_capped(state, access, current, SIDEBAR_MAX_ENTRIES)
}

fn sidebar_capped(state: &AppState, access: &Access, current: &str, cap: usize) -> String {
    use std::collections::{HashMap, VecDeque};
    let Access::Session { token, .. } = access else { return String::new() };
    let mut children: HashMap<String, Vec<(String, String, bool)>> = HashMap::new();
    let mut more: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut queue: VecDeque<String> = VecDeque::from([String::new()]);
    let mut count = 0usize;
    // Breadth first: when the cap is hit the deepest folders are the ones left out.
    while let Some(folder) = queue.pop_front() {
        if count >= cap {
            more.insert(folder);
            continue;
        }
        let Ok(list) = state.store.list(token, &folder) else {
            continue;
        };
        let mut kids = Vec::new();
        for e in list.entries {
            if count >= cap {
                more.insert(folder.clone());
                break;
            }
            count += 1;
            let dir = e.kind == "dir";
            if dir {
                queue.push_back(e.path.clone());
            }
            kids.push((e.name, e.path, dir));
        }
        children.insert(folder, kids);
    }
    fn render_level(folder: &str, children: &HashMap<String, Vec<(String, String, bool)>>, more: &std::collections::HashSet<String>, current: &str, out: &mut String) {
        out.push_str("<ul>");
        for (name, path, dir) in children.get(folder).map(Vec::as_slice).unwrap_or(&[]) {
            let enc = render::encode_path(path);
            if *dir {
                let on_path = current == path || current.strip_prefix(path.as_str()).is_some_and(|r| r.starts_with('/'));
                let cur = current == path;
                out.push_str(&format!(
                    "<li><details{}><summary><a href=\"/view/{}/\"{}>{}/</a></summary>",
                    if on_path { " open" } else { "" },
                    esc(&enc),
                    if cur { " class=\"cur\" aria-current=\"page\"" } else { "" },
                    esc(name)
                ));
                render_level(path, children, more, current, out);
                out.push_str("</details></li>");
            } else {
                let cur = current == path;
                out.push_str(&format!(
                    "<li><a href=\"/view/{}\"{}>{}</a></li>",
                    esc(&enc),
                    if cur { " class=\"cur\" aria-current=\"page\"" } else { "" },
                    esc(name)
                ));
            }
        }
        if more.contains(folder) {
            out.push_str(&format!("<li class=\"muted\"><a href=\"/view/{}{}\">more...</a></li>", esc(&render::encode_path(folder)), if folder.is_empty() { "" } else { "/" }));
        }
        out.push_str("</ul>");
    }
    let mut out = String::from("<nav class=\"side\" aria-label=\"Folders\"><details class=\"sidewrap\" open><summary>Folders</summary>");
    render_level("", &children, &more, current, &mut out);
    let mounted = mount_tree(state, token, current, children.get("").map(Vec::as_slice).unwrap_or(&[]));
    if mounted.is_empty() && children.get("").map_or(true, |k| k.is_empty()) {
        return String::new();
    }
    out.push_str(&mounted);
    out.push_str("</details></nav>");
    out
}

/// The `@alias/` entries of the sidebar: folders shared with this user by paired servers and by
/// local users. Only the granted folders are listed until the current page is inside one; then the
/// folders on the way to it are filled in by asking the owner.
fn mount_tree(state: &AppState, token: &Token, current: &str, local_top: &[(String, String, bool)]) -> String {
    let current = current.trim_end_matches('/');
    let mut out = String::new();
    for row in crate::peer::mounts::sidebar_mounts(&state.store, token) {
        let Some(alias) = row["alias"].as_str() else { continue };
        // A local owner already in the tree (the pages of a local share) is not listed twice.
        if local_top.iter().any(|(n, _, _)| n.eq_ignore_ascii_case(alias)) {
            continue;
        }
        let remote = row["kind"].as_str() != Some("local");
        let root = format!("@{alias}");
        let mut granted: Vec<String> = row["granted"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or(&[])
            .iter()
            .filter_map(|g| g["path"].as_str()?.strip_prefix(&root).map(|r| r.trim_matches('/').to_string()))
            .filter(|r| !r.is_empty())
            .collect();
        granted.sort();
        granted.dedup();
        // A folder inside another granted folder shows when that one is opened.
        let all = granted.clone();
        granted.retain(|g| !all.iter().any(|o| o != g && g.starts_with(&format!("{o}/"))));
        let status = row["status"].as_str().filter(|s| *s != "active").map(|s| format!(" <span class=\"muted\">({})</span>", esc(s))).unwrap_or_default();
        let open = current == root || current.starts_with(&format!("{root}/"));
        out.push_str(&format!(
            "<li><details{}><summary><a href=\"/view/@{}/\"{}>@{}/</a>{status}</summary><ul>",
            if open { " open" } else { "" },
            esc(&render::encode_path(alias)),
            if current == root { " class=\"cur\" aria-current=\"page\"" } else { "" },
            esc(alias),
        ));
        for rel in granted {
            let is_dir = !rel.ends_with(".md");
            mount_node(state, token, alias, &rel, &rel, is_dir, remote, current, &mut out);
        }
        out.push_str("</ul></details></li>");
    }
    if out.is_empty() {
        out
    } else {
        format!("<ul class=\"mounts\">{out}</ul>")
    }
}

#[allow(clippy::too_many_arguments)]
fn mount_node(state: &AppState, token: &Token, alias: &str, rel: &str, label: &str, is_dir: bool, remote: bool, current: &str, out: &mut String) {
    let full = format!("@{alias}/{rel}");
    let href = format!("/view/@{}/{}", render::encode_path(alias), render::encode_path(rel));
    let cur = if current == full { " class=\"cur\" aria-current=\"page\"" } else { "" };
    if !is_dir {
        out.push_str(&format!("<li><a href=\"{}\"{cur}>{}</a></li>", esc(&href), esc(label)));
        return;
    }
    let on_path = current == full || current.starts_with(&format!("{full}/"));
    out.push_str(&format!(
        "<li><details{}><summary><a href=\"{}/\"{cur}>{}/</a></summary>",
        if on_path { " open" } else { "" },
        esc(&href),
        esc(label)
    ));
    if on_path && remote {
        out.push_str("<ul>");
        for (path, dir) in crate::peer::viewer::tree_children(state, token, alias, rel) {
            let name = path.rsplit('/').next().unwrap_or("").to_string();
            mount_node(state, token, alias, &path, &name, dir, remote, current, out);
        }
        out.push_str("</ul>");
    }
    out.push_str("</details></li>");
}

/// `GET /search?q=`: session users only. Share links have no search.
pub async fn search_page(
    State(state): State<Arc<AppState>>,
    peer: Peer,
    headers: HeaderMap,
    Query(q): Query<SearchQuery>,
) -> Response {
    let ip = state.client_ip(&headers, peer.0);
    blocking(move || {
        let access = match identify(&state, &headers, None, &ip, "search") {
            Ok(a @ Access::Session { .. }) => a,
            Ok(_) | Err(_) => return login_redirect("search"),
        };
        let query = q.q.unwrap_or_default();
        let mut body = String::from("<h1>Search</h1>");
        if !query.trim().is_empty() {
            match access.token().grants.is_empty() {
                true => body.push_str("<p class=\"muted\">No folders are granted to you.</p>"),
                false => match state.store.search(access.token(), &query, None) {
                    Ok(res) => body.push_str(&search_results(&res)),
                    Err(e) => body.push_str(&format!("<p class=\"error\">{}</p>", esc(&e.message))),
                },
            }
        }
        page_response(&headers, &access, "Search", &body)
    })
    .await
}

fn search_results(res: &SearchResult) -> String {
    let mut out = format!("<p class=\"muted\">{} hit(s) for &quot;{}&quot;{}</p><ul class=\"hits\">",
        res.hits.len(),
        esc(&res.query),
        if res.truncated { " (truncated)" } else { "" }
    );
    for h in &res.hits {
        out.push_str(&format!(
            "<li><a href=\"/view/{}\">{}</a>:{} <span class=\"snippet\">{}</span></li>",
            esc(&render::encode_path(&h.path)),
            esc(&h.path),
            h.line,
            esc(&h.text)
        ));
    }
    out.push_str("</ul>");
    if res.match_mode != "phrase" {
        out.push_str("<p class=\"muted\">The exact phrase was not found, so these lines match some of the words.</p>");
    }
    if let Some(h) = res.hint {
        out.push_str(&format!("<p class=\"muted\">{}</p>", esc(h)));
    }
    if res.skipped_count > 0 {
        out.push_str(&format!(
            "<p class=\"muted\">{} note(s) were not searched because they are too large or not valid UTF-8: {}</p>",
            res.skipped_count,
            res.skipped.iter().map(|s| esc(&s.path)).collect::<Vec<_>>().join(", ")
        ));
    }
    out
}

/// `GET /static/vault.css`.
pub async fn stylesheet() -> Response {
    respond_bytes(StatusCode::OK, "text/css; charset=utf-8", CSS.as_bytes().to_vec(), &[])
}

const CSS: &str = r#":root{--bg:#fbfaf7;--fg:#1d1d1b;--muted:#6b6a63;--line:#e2dfd6;--accent:#2e5e8c;--code:#f0eee8;--err:#a32020}
@media (prefers-color-scheme: dark){:root:not([data-theme="light"]){--bg:#17181a;--fg:#e8e6df;--muted:#9a988f;--line:#33353a;--accent:#8ab4e0;--code:#222428;--err:#ff8a8a}}
:root[data-theme="dark"]{--bg:#17181a;--fg:#e8e6df;--muted:#9a988f;--line:#33353a;--accent:#8ab4e0;--code:#222428;--err:#ff8a8a}
*{box-sizing:border-box}
html{overflow-anchor:none}
html,body{margin:0;padding:0;background:var(--bg);color:var(--fg);font:16px/1.6 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
a{color:var(--accent)}
.top{display:flex;flex-wrap:wrap;align-items:center;gap:.75rem;padding:.6rem 16px;border-bottom:1px solid var(--line)}
.brand{font-weight:700;text-decoration:none;color:var(--fg);margin-right:auto}
.search input{font:inherit;padding:.3rem .5rem;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--fg);width:12rem;max-width:45vw}
.who{color:var(--muted);font-size:.9rem}
.ok{color:#2a7a3a}
.logout button,.login button{font:inherit;padding:.35rem .8rem;border-radius:6px;border:1px solid var(--line);background:var(--code);color:var(--fg);cursor:pointer}
.refresh{font:inherit;font-size:.9rem;padding:.3rem .7rem;border-radius:6px;border:1px solid var(--line);background:var(--code);color:var(--fg);cursor:pointer}
.refresh:disabled{opacity:.6;cursor:wait}
.refresh-wrap{display:inline-flex;align-items:center;gap:.5rem;flex-wrap:wrap}
.refresh-status{font-size:.85rem;color:var(--muted)}
.refresh-status.ok{color:#2a7a3a}
.refresh-status.error{color:var(--err)}
@media (max-width:760px){.refresh{min-height:2.75rem;padding:.5rem .9rem}}
main{max-width:52rem;margin:0 auto;padding:1rem 16px 3rem}
h1{font-size:1.6rem;margin:.4rem 0 .6rem}
h2{font-size:1.15rem}
.crumbs{font-size:.9rem;color:var(--muted);margin-bottom:.4rem;word-break:break-word}
.crumbs a{color:var(--muted)}
.note-head{display:flex;justify-content:space-between;align-items:baseline;gap:1rem}
.raw{font-size:.85rem}
.agent-hint{font-size:.8rem;word-break:break-all}
.muted{color:var(--muted)}
.error{color:var(--err)}
.untrusted{white-space:pre-wrap;overflow-wrap:anywhere;margin:.4rem 0;padding:.5rem .8rem;border-left:3px solid var(--err);background:var(--code)}
.codebox{font:1.3rem/1.2 ui-monospace,monospace;letter-spacing:.2em;padding:.1rem .5rem;background:var(--code);border:1px solid var(--line);border-radius:6px}
.layout{display:flex;align-items:flex-start;gap:1rem;max-width:80rem;margin:0 auto}
.layout main{flex:1;min-width:0;margin:0}
.side{flex:0 0 16rem;max-width:16rem;padding:.8rem 0 1rem 16px;font-size:.9rem;overflow-wrap:anywhere}
.side ul{list-style:none;margin:0;padding-left:.9rem}
.side>details>ul{padding-left:0}
.side summary{cursor:pointer}
.side a{text-decoration:none}
.side a.cur{font-weight:700}
@media (max-width:760px){.layout{display:block}.side{max-width:none;padding:.5rem 16px;border-bottom:1px solid var(--line)}.side>details:not([open])>ul{display:none}}
.listing{list-style:none;padding:0}
.listing li{padding:.35rem 0;border-bottom:1px solid var(--line)}
.hits li{padding:.4rem 0;border-bottom:1px solid var(--line)}
.snippet{color:var(--muted);font-size:.92rem;word-break:break-word}
.frontmatter{border-collapse:collapse;margin:.5rem 0 1rem;font-size:.92rem}
.frontmatter th,.frontmatter td{border:1px solid var(--line);padding:.25rem .6rem;text-align:left;vertical-align:top}
.frontmatter th{color:var(--muted);font-weight:600}
.md{overflow-wrap:anywhere}
.md img{max-width:100%}
.md table{border-collapse:collapse;display:block;overflow-x:auto;max-width:100%}
.md th,.md td{border:1px solid var(--line);padding:.3rem .6rem}
.md th{background:var(--code)}
.md pre{background:var(--code);padding:.8rem;border-radius:6px;overflow-x:auto;font-size:.88rem;line-height:1.45}
.md code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.92em}
.md :not(pre)>code{background:var(--code);padding:.05rem .3rem;border-radius:4px}
.md blockquote{margin:.8rem 0;padding:.1rem 1rem;border-left:3px solid var(--line);color:var(--muted)}
.md hr{border:0;border-top:1px solid var(--line)}
.md .footnote-definition{font-size:.9rem;color:var(--muted)}
.wiki-missing{color:var(--muted);text-decoration:underline dotted}
.backlinks{margin-top:2rem;border-top:1px solid var(--line);padding-top:.5rem}
.login{display:flex;flex-direction:column;gap:.8rem;max-width:22rem}
.tokens{border-collapse:collapse;display:block;overflow-x:auto;max-width:100%}.tokens th,.tokens td{text-align:left;padding:.25rem .6rem;border-bottom:1px solid var(--line)}.tokens form{margin:0}
fieldset{border:1px solid var(--line);padding:.4rem .8rem}.opt{display:block}.newtoken{border:2px solid var(--line);padding:0 1rem;margin:1rem 0}.tokenbox{width:100%;max-width:40rem;font-family:monospace}
.login label{display:flex;flex-direction:column;gap:.25rem;color:var(--muted)}
.login input{font:inherit;padding:.5rem;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--fg)}
/* ---- admin ---- */
:root{--card:#fff;--ok:#1f7a35;--ok-bg:#e4f3e7;--warn:#8a5a00;--warn-bg:#fdf1d6;--info:#1f4e7a;--info-bg:#e1ecf7;--off:#5a5a55;--off-bg:#ecebe6;--err-bg:#fbe7e7;--radius:10px;--focus:#2e5e8c}
@media (prefers-color-scheme: dark){:root:not([data-theme="light"]){--card:#1e2023;--ok:#7fd391;--ok-bg:#1c3324;--warn:#f0c36a;--warn-bg:#382d14;--info:#9ec5ec;--info-bg:#1b2c3f;--off:#aaa89f;--off-bg:#2a2c30;--err-bg:#3a1f1f;--focus:#8ab4e0}}
:root[data-theme="dark"]{--card:#1e2023;--ok:#7fd391;--ok-bg:#1c3324;--warn:#f0c36a;--warn-bg:#382d14;--info:#9ec5ec;--info-bg:#1b2c3f;--off:#aaa89f;--off-bg:#2a2c30;--err-bg:#3a1f1f;--focus:#8ab4e0}
:focus-visible{outline:2px solid var(--focus);outline-offset:2px}
.tabs{display:flex;gap:.25rem;border-bottom:1px solid var(--line);margin:.2rem 0 1rem;overflow-x:auto}
.tabs a{padding:.55rem .9rem;text-decoration:none;color:var(--muted);border-bottom:2px solid transparent;margin-bottom:-1px;white-space:nowrap}
.tabs a:hover{color:var(--fg)}
.tabs a[aria-current="page"]{color:var(--fg);font-weight:600;border-bottom-color:var(--accent)}
.pagehead{display:flex;justify-content:space-between;align-items:flex-start;gap:1rem;flex-wrap:wrap;margin:.2rem 0 1rem}
.pagehead h1{margin:0;display:flex;align-items:center;gap:.6rem;flex-wrap:wrap}
.pagehead .lede{margin:.25rem 0 0}
.actions{display:flex;gap:.5rem;flex-wrap:wrap}
.small{font-size:.85rem}
.crumbs{margin:.2rem 0 0}
.badge{display:inline-block;padding:.1rem .6rem;border-radius:999px;font-size:.78rem;font-weight:600;line-height:1.5;background:var(--off-bg);color:var(--off);vertical-align:middle;white-space:nowrap}
.badge.good{background:var(--ok-bg);color:var(--ok)}
.badge.warn{background:var(--warn-bg);color:var(--warn)}
.badge.info{background:var(--info-bg);color:var(--info)}
.badge.off{background:var(--off-bg);color:var(--off)}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:.4rem;font:inherit;font-size:.92rem;line-height:1.2;padding:.5rem .95rem;min-height:2.4rem;border-radius:8px;border:1px solid var(--line);background:var(--card);color:var(--fg);cursor:pointer;text-decoration:none}
.btn:hover{border-color:var(--muted)}
.btn.primary{background:var(--accent);border-color:var(--accent);color:#fff}
.btn.primary:hover{filter:brightness(1.08)}
@media (prefers-color-scheme: dark){:root:not([data-theme="light"]) .btn.primary{color:#101214}}
:root[data-theme="dark"] .btn.primary{color:#101214}
.btn.danger{background:transparent;border-color:var(--err);color:var(--err)}
.btn.danger:hover{background:var(--err-bg)}
.btn.small{padding:.25rem .65rem;min-height:2rem;font-size:.85rem}
.card{background:var(--card);border:1px solid var(--line);border-radius:var(--radius);padding:1rem 1.2rem;margin:0 0 1rem}
.card h2{margin:0 0 .7rem;font-size:1.1rem}
.card h3{margin:1.2rem 0 .5rem;padding-top:1rem;border-top:1px solid var(--line);font-size:.98rem}
.card hr{border:0;border-top:1px solid var(--line);margin:1rem 0}
.danger-zone{border-color:var(--err)}
.danger-zone h2{color:var(--err)}
.cols{display:grid;grid-template-columns:1fr 1fr;gap:1rem;align-items:start}
.cols .card{margin:0 0 1rem}
main:has(.tabs),main:has(.narrow){max-width:68rem}
main:has(.narrow){max-width:30rem}
.cols.wide{grid-template-columns:1fr 1fr}
.steps{padding-left:1.3rem;margin:.2rem 0 1rem}.steps li{margin:.15rem 0}
.card.narrow{max-width:30rem}
@media (max-width:700px){.cols{grid-template-columns:1fr}}
.alert{padding:.65rem .9rem;border-radius:8px;margin:0 0 1rem;border:1px solid transparent}
.alert.ok{background:var(--ok-bg);color:var(--ok);border-color:var(--ok)}
.alert.error{background:var(--err-bg);color:var(--err);border-color:var(--err)}
.notice{background:var(--code);border-radius:8px;padding:.5rem .8rem;margin:0 0 1rem;color:var(--muted);font-size:.9rem}
.toolbar{display:flex;gap:.5rem;margin:0 0 .5rem;max-width:30rem}
.toolbar input{flex:1;min-width:0}
form.form{display:flex;flex-direction:column;gap:.9rem;max-width:none}
.form label{display:flex;flex-direction:column;gap:.3rem;font-size:.92rem;font-weight:600;color:var(--fg)}
.form .hint{font-weight:400;color:var(--muted);font-size:.82rem}
.form input:not([type=checkbox]):not([type=radio]),.form select,.form textarea,.toolbar input{font:inherit;font-weight:400;padding:.5rem .65rem;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--fg);width:100%;min-height:2.5rem}
.form textarea{resize:vertical}
.form textarea.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.88rem}
.form input:focus,.form select:focus,.form textarea:focus,.toolbar input:focus{border-color:var(--focus);outline:2px solid var(--focus);outline-offset:0}
input[type=checkbox],input[type=radio]{width:auto;min-height:0;padding:0;display:inline-block;flex:0 0 auto;margin:.2rem 0 0}
label.opt,.login label.opt,.form label.opt{display:flex;flex-direction:row;align-items:flex-start;gap:.55rem;font-weight:400}
.login label.opt input,.form label.opt input{width:1rem;height:1rem;min-height:0;padding:0}
.form label.opt{flex-direction:row;align-items:flex-start;gap:.55rem;font-weight:400}
.form label.opt input{margin-top:.25rem;flex:0 0 auto;width:1rem;height:1rem;min-height:0}
.form fieldset{border:1px solid var(--line);border-radius:8px;padding:.5rem .9rem .7rem}
.form legend{font-weight:600;font-size:.92rem;padding:0 .3rem}
.formactions{display:flex;gap:.5rem;flex-wrap:wrap;margin-top:.2rem}
.grid2,.grid4{display:grid;gap:.9rem}
.grid2{grid-template-columns:1fr 1fr}
.grid4{grid-template-columns:repeat(4,1fr)}
@media (max-width:760px){.grid4{grid-template-columns:1fr 1fr}}
@media (max-width:520px){.grid2,.grid4{grid-template-columns:1fr}}
.tablewrap{overflow-x:auto;border:1px solid var(--line);border-radius:var(--radius);background:var(--card);margin:.4rem 0 1rem}
.card .tablewrap{margin-top:0}
.tbl{width:100%;border-collapse:collapse;font-size:.92rem}
.tbl th{text-align:left;font-size:.78rem;text-transform:uppercase;letter-spacing:.04em;color:var(--muted);font-weight:600;padding:.6rem .9rem;border-bottom:1px solid var(--line);white-space:nowrap}
.tbl td{padding:.65rem .9rem;border-bottom:1px solid var(--line);vertical-align:middle}
.tbl tbody tr:last-child td{border-bottom:0}
.tbl tbody tr:hover{background:var(--code)}
.tbl .num{text-align:right;font-variant-numeric:tabular-nums}
.tbl form{margin:0}
.rowlink{font-weight:600;text-decoration:none}
.rowlink:hover{text-decoration:underline}
.kv{border-collapse:collapse;width:100%;font-size:.92rem}
.kv th{width:9rem;text-align:left;color:var(--muted);font-weight:600;padding:.4rem .6rem .4rem 0;vertical-align:top}
.kv td{padding:.4rem 0}
.empty{text-align:center;padding:1.5rem 1rem;color:var(--muted);border:1px dashed var(--line);border-radius:var(--radius);margin:.4rem 0 1rem}
.narrow{max-width:26rem}
.newtoken{border:1px solid var(--ok);background:var(--ok-bg);border-radius:var(--radius);padding:.2rem 1.2rem 1rem}
.tokenbox{width:100%;max-width:none;font:.9rem ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;padding:.55rem .65rem;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--fg)}
@media (max-width:600px){main{padding:.8rem 16px 2rem}h1{font-size:1.35rem}.who{display:none}}

.items{list-style:none;margin:.4rem 0 1rem;padding:0;display:grid;gap:.8rem}
.item{background:var(--card);border:1px solid var(--line);border-radius:var(--radius);padding:.7rem 1rem;min-width:0;overflow-wrap:anywhere}
.item-name{margin:0 0 .4rem;font-size:1rem;overflow-wrap:anywhere}
.item dl{margin:0;display:grid;gap:.35rem}
.item dl>div{display:grid;grid-template-columns:minmax(7rem,9rem) minmax(0,1fr);gap:.6rem;align-items:baseline}
.item dt{color:var(--muted);font-size:.9rem}
.item dd{margin:0;min-width:0;overflow-wrap:anywhere;word-break:break-word}
.item dd code,.item h3 code{overflow-wrap:anywhere;word-break:break-all;white-space:normal}
.item-actions{display:flex;flex-wrap:wrap;align-items:center;gap:.5rem;margin:.7rem 0 0}
.item-actions form{margin:0}
@media (max-width:600px){.item dl>div{grid-template-columns:1fr;gap:.1rem}}
.account-nav a[aria-current="page"]{color:var(--fg);font-weight:600;text-decoration:none}
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn css_keeps_checkbox_and_radio_inline_with_label() {
        assert!(CSS.contains("input[type=checkbox],input[type=radio]{width:auto;"));
        assert!(CSS.contains("label.opt,.login label.opt,.form label.opt{display:flex;flex-direction:row;"));
    }

    #[test]
    fn esc_covers_html_metacharacters() {
        assert_eq!(esc("<a href=\"x\">'&'</a>"), "&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39;&lt;/a&gt;");
    }
}
