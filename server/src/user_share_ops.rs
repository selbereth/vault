//! Share operations in one place (SHARING-PLAN S14, S19). The HTTP API, MCP tools and viewer call
//! these four functions; policy lives in `user_shares`, `fed_share` and `share`.
//!
//! Id prefixes tell the kind: `us_` local, `pg_` federated (a `PeerGrant`), `shl_` public link.
//! Only the owner of a home shares a path of it: a path the caller does not own, including a
//! `@owner/...` mount path, is refused here, so a recipient cannot re-share.

use std::{collections::HashSet, path::Path};

use serde_json::{json, Value};

use crate::{
    access::offers,
    audit,
    config::{home_owner, Access, Config, Token},
    error::{Result, VaultError},
    fed_share, paths, share,
    store::Store,
    user_shares::{self, UserShares},
    util::rfc3339,
};

fn access_str(a: Access) -> &'static str {
    match a {
        Access::Read => "read",
        Access::ReadWrite => "readwrite",
    }
}

/// Share `path` (in the caller's own home) with `with`: a local user name, `name@host`, or
/// `public`. `expires_in_days` applies to federated and public shares; local shares have no
/// expiry. `access` may be `readwrite` for a local user only (public and federated stay read). Returns `{id, kind, path, with, access, ...}`; public adds `url`, `expires_at`
/// (null when it never expires) and `never_expires`; federated adds `expires_at`.
pub fn share_with(
    cfg: &Config,
    store: &Store,
    data_dir: &Path,
    caller: &Token,
    path: &str,
    with: &str,
    access: Access,
    expires_in_days: Option<u64>,
    now: u64,
) -> Result<Value> {
    let r = share_with_inner(cfg, store, data_dir, caller, path, with, access, expires_in_days, now);
    // Audit (SHARING-PLAN S22): kind and grantee are public/`name@host`/user only, the path is
    // redacted like every home path, and neither the link, its secret nor note titles appear.
    let with_t = with.trim();
    let kind = if with_t.eq_ignore_ascii_case("public") {
        "public"
    } else if with_t.contains('@') {
        "federated"
    } else {
        "local"
    };
    let red = redact(cfg, path);
    let (id, res) = match &r {
        Ok(v) => (v["id"].as_str().map(str::to_string), "ok"),
        Err(e) => (None, result_code(e)),
    };
    let grantee = (!with_t.is_empty()).then(|| with_t.to_ascii_lowercase());
    audit::share_event(data_dir, "share.create", &caller.user, &via(caller), kind, id.as_deref(), grantee.as_deref(), Some(&red), res);
    r
}

/// Audit `via`: `session:<user>` stays, a stored token becomes `token:<label>`.
fn via(caller: &Token) -> String {
    if caller.label.starts_with("session:") {
        caller.label.clone()
    } else {
        format!("token:{}", caller.label)
    }
}

/// The path as the audit log may hold it: any home path becomes `<user>/(private)`; a `@owner/..`
/// mount path is cut to `@owner/(private)`.
fn redact(cfg: &Config, path: &str) -> String {
    let t = path.trim();
    let comps: Vec<&str> = t.split('/').filter(|c| !c.is_empty() && *c != ".").collect();
    if let Some(owner) = comps.first().and_then(|c| c.strip_prefix('@')) {
        return format!("@{owner}/(private)");
    }
    crate::config::Private::all_homes(cfg).redact(t)
}

/// `denied` for refusals, otherwise the error code.
fn result_code(e: &VaultError) -> &'static str {
    match e.code() {
        "forbidden" => "denied",
        c => c,
    }
}

#[allow(clippy::too_many_arguments)]
fn share_with_inner(
    cfg: &Config,
    store: &Store,
    data_dir: &Path,
    caller: &Token,
    path: &str,
    with: &str,
    access: Access,
    expires_in_days: Option<u64>,
    now: u64,
) -> Result<Value> {
    let with = with.trim();
    if with.is_empty() {
        return Err(VaultError::bad_request("`with` is required: a user name, name@host or public"));
    }
    if expires_in_days == Some(0) {
        return Err(VaultError::bad_request("expires_in_days must be 1 or more"));
    }
    // No re-share: the path must lie in the caller's own home (a `@owner/...` mount never does).
    let rel = paths::normalize(path)?;
    let owned = !path.trim_start_matches('/').starts_with('@')
        && home_owner(cfg, &rel).is_some_and(|o| o.eq_ignore_ascii_case(&caller.user));
    if !owned {
        return Err(VaultError::forbidden(
            "you can only share paths in your own home; a path shared with you or owned by someone else cannot be re-shared",
        ));
    }
    if with.eq_ignore_ascii_case("public") {
        if access != Access::Read {
            return Err(VaultError::bad_request("public links are read only"));
        }
        let v = share::create(store, caller, &rel, expires_in_days, false)?;
        return Ok(json!({
            "id": v["id"],
            "kind": "public",
            "path": v["target"],
            "with": "public",
            "access": "read",
            "url": v["url"],
            "expires_at": v["expires_at"],
            "never_expires": v["never_expires"],
        }));
    }
    if with.contains('@') {
        let expires_at = expires_in_days.map(|d| now.saturating_add(d.saturating_mul(86_400)));
        let (id, status) = offers::offer_blocking(cfg, data_dir, caller, &rel, with, access, expires_at, now)?;
        return Ok(json!({
            "id": id,
            "kind": "federated",
            "path": rel,
            "with": with,
            "access": access_str(access),
            "status": if status == offers::OfferStatus::Accepted { "accepted" } else { "waiting for them to accept" },
            "expires_at": expires_at.map(rfc3339),
        }));
    }
    let id = user_shares::create(cfg, store, caller, &rel, with, access, now)?;
    Ok(json!({
        "id": id,
        "kind": "local",
        "path": rel,
        "with": with.to_ascii_lowercase(),
        "access": access_str(access),
        "expires_at": Value::Null,
    }))
}

/// The caller's own shares of all three kinds: `{shares: [{id, kind, path, with, access,
/// revoked, expired, expires_at, created_at}]}`. Revoked and expired rows are included.
pub fn list_shares(cfg: &Config, store: &Store, data_dir: &Path, caller: &Token, now: u64) -> Result<Value> {
    let _ = cfg;
    let mut out: Vec<Value> = Vec::new();
    for s in user_shares::list_mine(store, caller)? {
        out.push(json!({
            "id": s.id, "kind": "local", "path": s.path, "with": s.grantee, "access": access_str(s.access),
            "revoked": !s.active_at(now), "expired": false, "expires_at": Value::Null,
            "created_at": rfc3339(s.created_at),
        }));
    }
    for g in fed_share::list_peer_shares(data_dir, caller)? {
        let expired = g.expires_at.is_some_and(|e| e <= now);
        out.push(json!({
            "id": g.id, "kind": "federated", "path": g.folder, "with": g.grantee, "access": access_str(g.access),
            "revoked": g.revoked_at.is_some_and(|r| r <= now), "expired": expired,
            "expires_at": g.expires_at.map(rfc3339), "created_at": rfc3339(g.created_at),
        }));
    }
    for o in offers::sent(data_dir, &caller.user)? {
        // An accepted offer shows as its grant row above.
        if o.status == offers::OfferStatus::Accepted || (o.grant_id.is_some() && o.status == offers::OfferStatus::Withdrawn) || crate::store::access_for(caller, &o.path).is_none() {
            continue;
        }
        let status = match o.status {
            offers::OfferStatus::Rejected => "rejected",
            offers::OfferStatus::Withdrawn => "revoked",
            _ if o.open(now) => "waiting",
            _ => "expired",
        };
        out.push(json!({
            "id": o.id, "kind": "federated", "path": o.path, "with": o.other, "access": access_str(o.level), "status": status,
            "revoked": matches!(status, "rejected" | "revoked"), "expired": status == "expired",
            "expires_at": o.share_expires_at.map(rfc3339), "created_at": rfc3339(o.created_at),
        }));
    }
    let pub_rows = share::list(store, caller)?;
    for s in pub_rows["shares"].as_array().cloned().unwrap_or_default() {
        out.push(json!({
            "id": s["id"], "kind": "public", "path": s["target"], "with": "public", "access": "read",
            "revoked": s["state"] == "revoked", "expired": s["state"] == "expired",
            "expires_at": s["expires_at"], "created_at": s["created_at"],
        }));
    }
    Ok(json!({ "shares": out }))
}

/// Revoke one of the caller's own shares by id (`us_` local, `pg_` federated, `shl_` public).
/// Returns `{id, kind, revoked: true}`. Another user's id, or an unknown one, is `not_found`.
pub fn revoke_share(cfg: &Config, store: &Store, data_dir: &Path, caller: &Token, id: &str, now: u64) -> Result<Value> {
    // Look the row up first (own shares only) so the audit line can carry kind, grantee and path.
    let row = list_shares(cfg, store, data_dir, caller, now).ok().and_then(|l| {
        l["shares"].as_array().and_then(|a| a.iter().find(|s| s["id"] == id).cloned())
    });
    let r = revoke_share_inner(store, data_dir, caller, id, now);
    let kind = match &r {
        Ok(v) => v["kind"].as_str().unwrap_or("-").to_string(),
        Err(_) => row.as_ref().and_then(|s| s["kind"].as_str()).map(str::to_string).unwrap_or_else(|| {
            if id.starts_with("us_") { "local" } else if id.starts_with("pg_") || id.starts_with("of_") { "federated" } else if id.starts_with("shl_") { "public" } else { "-" }.to_string()
        }),
    };
    let grantee = row.as_ref().and_then(|s| s["with"].as_str()).map(str::to_string);
    let path = row.as_ref().and_then(|s| s["path"].as_str()).map(|p| redact(cfg, p));
    let res = match &r {
        Ok(_) => "ok",
        Err(e) => result_code(e),
    };
    audit::share_event(data_dir, "share.revoke", &caller.user, &via(caller), &kind, Some(id), grantee.as_deref(), path.as_deref(), res);
    r
}

fn revoke_share_inner(store: &Store, data_dir: &Path, caller: &Token, id: &str, now: u64) -> Result<Value> {
    let kind = if id.starts_with("us_") {
        user_shares::revoke(store, caller, id, now)?;
        "local"
    } else if id.starts_with("pg_") {
        fed_share::revoke_peer_share(data_dir, caller, id, now)?;
        "federated"
    } else if id.starts_with("of_") {
        if !offers::sent(data_dir, &caller.user)?.iter().any(|o| o.id == id && crate::store::access_for(caller, &o.path).is_some()) {
            return Err(VaultError::not_found("no such share"));
        }
        offers::withdraw(data_dir, &caller.user, id, now)?;
        "federated"
    } else if id.starts_with("shl_") {
        share::revoke(store, caller, id)?;
        "public"
    } else {
        return Err(VaultError::not_found(format!("no share '{id}'")));
    };
    Ok(json!({ "id": id, "kind": kind, "revoked": true }))
}

/// Local shares made to the caller that work right now (row active, owner active, owner's grants
/// still cover the path): `{shared: [{owner, path, mount: "@<owner>/<path>", access}]}`. `access`
/// is what the caller can really do now: `readwrite` only when the share is readwrite, the owner
/// still has readwrite on the path and the caller's token is full and readwrite.
pub fn shared_with_me(cfg: &Config, store: &Store, data_dir: &Path, caller: &Token, now: u64) -> Result<Value> {
    let live: HashSet<String> = store.shares_for_principal(cfg, caller, now).into_iter().collect();
    let rw: HashSet<String> = store.rw_shares_for_principal(cfg, caller, now).into_iter().collect();
    let table = UserShares::load(data_dir)?;
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for s in table.list_for_grantee(&caller.user.to_ascii_lowercase(), now) {
        if !live.contains(&s.path) || !seen.insert(s.path.clone()) {
            continue;
        }
        let level = if rw.contains(&s.path) { Access::ReadWrite } else { Access::Read };
        out.push(json!({
            "owner": s.owner, "path": s.path, "mount": format!("@{}", s.path), "access": access_str(level),
        }));
    }
    // Offers from other servers that wait for this user (answer_share_offer or the website).
    let waiting: Vec<Value> = offers::waiting(data_dir, &caller.user, now)?.iter().map(offers::offer_json).collect();
    Ok(json!({ "shared": out, "offers": waiting }))
}
