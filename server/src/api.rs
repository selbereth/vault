//! Operation layer shared by the HTTP API (`/api/<op>`) and the MCP facade (`/mcp`).
//! Grant checks live in `store`; this module only parses arguments and routes.

use std::path::Path;

use serde::Deserialize;
use serde_json::Value;

use crate::{
    audit,
    config::{AuditReads, Token},
    error::{Result, VaultError},
    peer, share,
    store::Store,
};

/// Forgiving argument set. `path` also accepts `identifier`; a few aliases are accepted.
/// `project` is accepted and ignored (single default project in v1).
#[allow(dead_code)]
#[derive(Deserialize, Default)]
pub struct Args {
    #[serde(alias = "identifier")]
    pub path: Option<String>,
    pub project: Option<String>,
    pub folder: Option<String>,
    #[serde(alias = "query")]
    pub q: Option<String>,
    #[serde(alias = "text")]
    pub content: Option<String>,
    pub append: Option<bool>,
    #[serde(alias = "checksum")]
    pub expected_checksum: Option<String>,
    #[serde(alias = "old_str")]
    pub old: Option<String>,
    #[serde(alias = "new_str")]
    pub new: Option<String>,
    /// Destination for `move`.
    #[serde(alias = "destination", alias = "target")]
    pub to: Option<String>,
    pub overwrite: Option<bool>,
    /// `delete_folder`: also delete what the folder holds.
    pub recursive: Option<bool>,
    /// Share links: lifetime in days (1 or more, default 14).
    pub expires_in_days: Option<u64>,
    /// Share links: `true` creates a link that never expires (do not combine with `expires_in_days`).
    pub never: Option<bool>,
    /// Share links: id of the link to revoke.
    pub id: Option<String>,
    /// `share_with`: who gets the share (a local user, `name@host` or `public`).
    pub with: Option<String>,
    /// `share_with`: `read` (default) or `readwrite`.
    pub access: Option<String>,
    /// `share` only: create (default), revoke or list.
    pub action: Option<String>,
    /// `search` with peers (PROTOCOL 10): page size (default 20, max 100).
    pub limit: Option<usize>,
    /// `search` with peers: the opaque `next_cursor` of the previous page.
    pub cursor: Option<String>,
    /// `find`: `note`, `folder` or `all`.
    #[serde(rename = "type")]
    pub kind: Option<String>,
    /// `find`: path pattern (`*`, `**`, `?`).
    pub glob: Option<String>,
    /// `find`: path starts with this text.
    pub prefix: Option<String>,
    /// `find`: frontmatter filters, `{"key": "value"}` or `["key=value"]`.
    pub fm: Option<Value>,
    /// `find`: include each note's frontmatter.
    pub with_frontmatter: Option<bool>,
    /// Change hooks: the hook to save (`set_hook`), see `hook_ops`.
    pub hook: Option<Value>,
    /// Change hooks: the hook's name (`remove_hook`, `test_hook`).
    pub name: Option<String>,
    /// Note rules: the rule to save (`set_note_schema`), see `schema_ops`.
    pub schema: Option<Value>,
}

/// Parse an HTTP body. An empty body means no arguments.
pub fn parse_body(body: &[u8]) -> Result<Args> {
    if body.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(Args::default());
    }
    serde_json::from_slice(body).map_err(|e| VaultError::bad_request(format!("invalid JSON body: {e}")))
}

/// Parse MCP tool arguments. Missing or null arguments mean none.
pub fn parse_value(v: Value) -> Result<Args> {
    if v.is_null() {
        return Ok(Args::default());
    }
    serde_json::from_value(v).map_err(|e| VaultError::bad_request(format!("invalid arguments: {e}")))
}

fn need_path(a: &Args) -> Result<&str> {
    a.path
        .as_deref()
        .ok_or_else(|| VaultError::bad_request("path (or identifier) is required"))
}

/// Run one operation for an authenticated token. Operation names match tool names.
pub fn dispatch(store: &Store, token: &Token, op: &str, a: &Args) -> Result<Value> {
    // Local `@owner/...` (S16, D5): a local user name wins over a peer alias, so this runs before
    // the share ops and every peer hook below. Nothing here is ever forwarded.
    if let Some(r) = local_owner_op(store, token, op, a) {
        return r;
    }
    if crate::hook_ops::TOOLS.contains(&op) {
        return crate::hook_ops::dispatch(store, token, op, a);
    }
    if crate::schema_ops::TOOLS.contains(&op) {
        return crate::schema_ops::dispatch(store, token, op, a);
    }
    if matches!(op, "share_with" | "list_shares" | "revoke_share" | "shared_with_me") {
        return user_share_op(store, token, op, a);
    }
    if matches!(op, "share" | "share_create" | "share_revoke" | "share_list") {
        return share_op(store, token, op, a);
    }
    // Federation hook (F10b): `search` fans out to the active peers (local first), or goes to one
    // peer when the folder is a mount path. `None`: no peer is involved, search stays local.
    if op == "search" {
        if let Some(v) = peer::fanout::search(store, token, a)? {
            return Ok(v);
        }
    }
    // Federation hook: a path or folder under a peer mount is served by the peer layer. A
    // `move` whose destination is a mount counts too (it is refused as cross-server there).
    let mounted = a.path.as_deref().or(a.folder.as_deref()).and_then(|p| peer::mounts::resolve_for(store, p)).or_else(|| {
        if op == "move" {
            a.to.as_deref().and_then(|p| peer::mounts::resolve_for(store, p))
        } else {
            None
        }
    });
    if let Some(mount) = mounted {
        return peer::mounts::handle(store, token, op, a, &mount);
    }
    let out = match op {
        "whoami" => serde_json::to_value(store.whoami(token)),
        "list" => {
            let mut v = serde_json::to_value(store.list(token, a.folder.as_deref().unwrap_or(""))?)
                .map_err(|e| VaultError::internal(format!("serialize: {e}")))?;
            // The root listing also shows the caller's mounts with their status.
            peer::mounts::decorate_root_list(store, token, a, &mut v);
            Ok(v)
        }
        "find" => Ok(store.find(
            token,
            &crate::find::FindQuery {
                folder: a.folder.clone().unwrap_or_default(),
                kind: a.kind.clone(),
                prefix: a.prefix.clone(),
                glob: a.glob.clone(),
                fm: crate::find::parse_fm(a.fm.as_ref())?,
                limit: a.limit,
                cursor: a.cursor.clone(),
                with_frontmatter: a.with_frontmatter.unwrap_or(false),
            },
        )?),
        "read" => {
            let mut v = serde_json::to_value(store.read(token, need_path(a)?)?)
                .map_err(|e| VaultError::internal(format!("serialize: {e}")))?;
            // `[[alias:note]]` links are resolved now, never stored (PROTOCOL 14).
            peer::links::decorate_read(store, token, a, &mut v);
            Ok(v)
        }
        "search" => {
            let q = a
                .q
                .as_deref()
                .ok_or_else(|| VaultError::bad_request("q (query) is required"))?;
            serde_json::to_value(store.search(token, q, a.folder.as_deref())?)
        }
        "write" => {
            let content = a
                .content
                .as_deref()
                .ok_or_else(|| VaultError::bad_request("content is required"))?;
            serde_json::to_value(store.write(
                token,
                need_path(a)?,
                content,
                a.append.unwrap_or(false),
                a.expected_checksum.as_deref(),
            )?)
        }
        "edit" => {
            let old = a
                .old
                .as_deref()
                .ok_or_else(|| VaultError::bad_request("old is required"))?;
            let new = a.new.as_deref().unwrap_or("");
            serde_json::to_value(store.edit(
                token,
                need_path(a)?,
                old,
                new,
                a.expected_checksum.as_deref(),
            )?)
        }
        "delete" => serde_json::to_value(store.delete(token, need_path(a)?)?),
        "delete_folder" => serde_json::to_value(store.delete_folder(token, need_path(a)?, a.recursive.unwrap_or(false))?),
        "backlinks" => serde_json::to_value(store.backlinks(token, need_path(a)?)?),
        "move" => {
            let to = a
                .to
                .as_deref()
                .ok_or_else(|| VaultError::bad_request("to (destination) is required"))?;
            serde_json::to_value(store.move_note(
                token,
                need_path(a)?,
                to,
                a.overwrite.unwrap_or(false),
            )?)
        }
        other => return Err(VaultError::bad_request(format!("unknown operation '{other}'"))),
    };
    out.map_err(|e| VaultError::internal(format!("serialize: {e}")))
}

/// `@x` or `@x/rest` where `x` is a LOCAL user (ASCII case ignored): `(user name, rest)`.
fn local_user_mount(store: &Store, path: &str) -> Option<(String, String)> {
    let rest = path.strip_prefix('@')?;
    let (name, tail) = rest.split_once('/').unwrap_or((rest, ""));
    let cfg = crate::config::Config::load(&store.data_dir().join("vault.toml")).ok()?;
    let user = cfg.users.iter().find(|u| u.name.eq_ignore_ascii_case(name))?;
    Some((user.name.to_ascii_lowercase(), tail.to_string()))
}

/// Store path for `@x/rest`: `x/rest`, normalized. `@x` and `@x/` give `x`.
fn local_store_path(owner: &str, tail: &str) -> Result<String> {
    let t = tail.trim_matches('/');
    let full = if t.is_empty() { owner.to_string() } else { format!("{owner}/{t}") };
    crate::paths::normalize(&full)
}

/// Serve `@owner/...` for a local owner from the caller's shares. Reads use the read shares;
/// `write`, `edit`, `delete` and `move` need a READWRITE share (`local_owner_write`); creating or
/// revoking shares there is never allowed. `None`: not a local-owner path (peer logic applies).
/// A path the caller may not see is `not_found`, in the same words as a missing note or folder.
fn local_owner_op(store: &Store, token: &Token, op: &str, a: &Args) -> Option<Result<Value>> {
    let first = a.path.as_deref().or(a.folder.as_deref());
    let hit = first.and_then(|p| local_user_mount(store, p));
    let to_hit = if op == "move" { a.to.as_deref().and_then(|p| local_user_mount(store, p)) } else { None };
    if hit.is_none() && to_hit.is_none() {
        return None;
    }
    if matches!(op, "share" | "share_create" | "share_revoke" | "share_with" | "revoke_share") {
        return Some(Err(VaultError::forbidden("shared paths cannot be shared again; '@owner/...' only the owner shares")));
    }
    if matches!(op, "write" | "edit" | "delete" | "delete_folder" | "move") {
        return Some(local_owner_write(store, token, op, a, hit, to_hit));
    }
    let (owner, tail) = hit?;
    Some(local_owner_read(store, token, op, a, &owner, &tail))
}

/// Write through a readwrite share. Rules (docs/SHARING.md): the path is addressed as
/// `@owner/...`; it must lie inside a share that is readwrite RIGHT NOW (owner active, owner's
/// current access still readwrite, token full-scope and readwrite); `delete` and `move` never
/// touch the share root (a shared folder or a shared single file); a `move` needs source and
/// destination inside the same share. Everything else (`..`, symlinks, case, aliases) is stopped
/// by `paths::normalize`, `local_user_mount` and the store's canonical-path checks against the
/// principal built by `Store::with_rw_shares`.
fn local_owner_write(
    store: &Store,
    token: &Token,
    op: &str,
    a: &Args,
    hit: Option<(String, String)>,
    to_hit: Option<(String, String)>,
) -> Result<Value> {
    let ro = || VaultError::forbidden("shared paths can be changed only through a share made readwrite by its owner");
    let cfg = crate::config::Config::load(&store.data_dir().join("vault.toml"))?;
    let now = crate::util::now_secs();
    let (owner, tail) = hit.ok_or_else(ro)?;
    let note = |tail: &str| -> Result<String> { crate::paths::note_path(&local_store_path(&owner, tail)?) };
    let rel = if op == "delete_folder" { local_store_path(&owner, &tail)? } else { note(&tail)? };
    let rel_to = if op == "move" {
        let (o2, t2) = to_hit.ok_or_else(ro)?;
        if o2 != owner {
            return Err(ro());
        }
        Some(note(&t2)?)
    } else {
        None
    };
    let rw = store.rw_shares_for_principal(&cfg, token, now);
    let lc = |p: &str| match p.split_once('/') {
        Some((h, r)) => format!("{}/{r}", h.to_ascii_lowercase()),
        None => p.to_ascii_lowercase(),
    };
    let rw: Vec<String> = rw.iter().map(|p| lc(p)).collect();
    let inside = |p: &str, share: &str| crate::paths::covers(share, &lc(p));
    let shielded = |p: &str| -> Result<()> {
        // `p` is inside some readwrite share; a stranger or a read share gets the plain refusal.
        if rw.iter().any(|s| inside(p, s)) { Ok(()) } else { Err(ro()) }
    };
    // Strictly below a share root: that root is a shared folder, or the one shared file itself.
    let below = |p: &str| rw.iter().any(|s| inside(p, s) && lc(p) != *s);
    match op {
        "write" | "edit" => shielded(&rel)?,
        "delete" | "delete_folder" => {
            shielded(&rel)?;
            if !below(&rel) {
                return Err(VaultError::forbidden("the root of a share cannot be deleted by the recipient"));
            }
        }
        _ => {
            let to = rel_to.as_deref().ok_or_else(ro)?;
            shielded(&rel)?;
            shielded(to)?;
            if !rw.iter().any(|s| inside(&rel, s) && inside(to, s) && lc(&rel) != *s && lc(to) != *s) {
                return Err(VaultError::forbidden("a move must stay inside one shared folder and cannot move the share root"));
            }
        }
    }
    let t = store.with_rw_shares(&cfg, token, now)?;
    let ser = |e: serde_json::Error| VaultError::internal(format!("serialize: {e}"));
    let mut v = match op {
        "write" => {
            let content = a.content.as_deref().ok_or_else(|| VaultError::bad_request("content is required"))?;
            serde_json::to_value(store.write(&t, &rel, content, a.append.unwrap_or(false), a.expected_checksum.as_deref())?).map_err(ser)?
        }
        "edit" => {
            let old = a.old.as_deref().ok_or_else(|| VaultError::bad_request("old is required"))?;
            serde_json::to_value(store.edit(&t, &rel, old, a.new.as_deref().unwrap_or(""), a.expected_checksum.as_deref())?).map_err(ser)?
        }
        "delete" => serde_json::to_value(store.delete(&t, &rel)?).map_err(ser)?,
        "delete_folder" => serde_json::to_value(store.delete_folder(&t, &rel, a.recursive.unwrap_or(false))?).map_err(ser)?,
        _ => serde_json::to_value(store.move_note(&t, &rel, rel_to.as_deref().unwrap_or(""), a.overwrite.unwrap_or(false))?).map_err(ser)?,
    };
    for k in ["path", "from", "to"] {
        at_path(&mut v[k], &owner);
    }
    Ok(v)
}

fn local_owner_read(store: &Store, token: &Token, op: &str, a: &Args, owner: &str, tail: &str) -> Result<Value> {
    let cfg = crate::config::Config::load(&store.data_dir().join("vault.toml"))?;
    let t = store.with_shares(&cfg, token, crate::util::now_secs())?;
    let rel = local_store_path(owner, tail)?;
    let is_folder_op = matches!(op, "list" | "find" | "search");
    let hide = |e: VaultError| -> VaultError {
        if e.kind == crate::error::Kind::Forbidden {
            let what = if is_folder_op { "folder" } else { "note" };
            VaultError::not_found(format!("no {what} '{rel}'"))
        } else {
            e
        }
    };
    let ser = |e: serde_json::Error| VaultError::internal(format!("serialize: {e}"));
    let mut v = match op {
        "read" => serde_json::to_value(store.read(&t, &rel).map_err(hide)?).map_err(ser)?,
        "list" => serde_json::to_value(store.list(&t, &rel).map_err(hide)?).map_err(ser)?,
        "backlinks" => serde_json::to_value(store.backlinks(&t, &rel).map_err(hide)?).map_err(ser)?,
        "find" => serde_json::to_value(
            store
                .find(
                    &t,
                    &crate::find::FindQuery {
                        folder: rel.clone(),
                        kind: a.kind.clone(),
                        prefix: a.prefix.clone(),
                        glob: a.glob.clone(),
                        fm: crate::find::parse_fm(a.fm.as_ref())?,
                        limit: a.limit,
                        cursor: a.cursor.clone(),
                        with_frontmatter: a.with_frontmatter.unwrap_or(false),
                    },
                )
                .map_err(hide)?,
        )
        .map_err(ser)?,
        "search" => {
            let q = a.q.as_deref().ok_or_else(|| VaultError::bad_request("q (query) is required"))?;
            serde_json::to_value(store.search(&t, q, Some(&rel)).map_err(hide)?).map_err(ser)?
        }
        other => return Err(VaultError::bad_request(format!("operation '{other}' is not available on '@{owner}/...'"))),
    };
    // Show the path the caller used: `x/...` becomes `@x/...` everywhere a result carries one.
    match op {
        "read" => at_path(&mut v["path"], owner),
        "list" | "find" => {
            at_path(&mut v["folder"], owner);
            at_each(&mut v["entries"], "path", owner);
        }
        "search" => at_each(&mut v["hits"], "path", owner),
        "backlinks" => {
            at_path(&mut v["path"], owner);
            at_each(&mut v["backlinks"], "path", owner);
        }
        _ => {}
    }
    Ok(v)
}

/// `owner` or `owner/rest` (a string value) becomes `@owner` or `@owner/rest`.
fn at_path(v: &mut Value, owner: &str) {
    if let Some(p) = v.as_str() {
        if p == owner || p.strip_prefix(owner).is_some_and(|r| r.starts_with('/')) {
            *v = Value::String(format!("@{p}"));
        }
    }
}

fn at_each(list: &mut Value, key: &str, owner: &str) {
    if let Some(items) = list.as_array_mut() {
        for it in items {
            at_path(&mut it[key], owner);
        }
    }
}

/// S20: the user-level share ops. They run with the caller's own token (no `with_shares`), so an
/// admin gets no extra reach: only the owner of a home shares paths in it.
fn user_share_op(store: &Store, token: &Token, op: &str, a: &Args) -> Result<Value> {
    let cfg = crate::config::Config::load(&store.data_dir().join("vault.toml"))?;
    let dir = store.data_dir();
    let now = crate::util::now_secs();
    match op {
        "share_with" => {
            let path = need_path(a)?;
            let with = a.with.as_deref().ok_or_else(|| VaultError::bad_request("with is required: a user name, name@host or public"))?;
            let access = match a.access.as_deref().map(str::trim).unwrap_or("read").to_ascii_lowercase().as_str() {
                "read" => crate::config::Access::Read,
                "readwrite" => crate::config::Access::ReadWrite,
                other => return Err(VaultError::bad_request(format!("access must be 'read' or 'readwrite', not '{other}'"))),
            };
            crate::user_share_ops::share_with(&cfg, store, dir, token, path, with, access, a.expires_in_days, now)
        }
        "list_shares" => crate::user_share_ops::list_shares(&cfg, store, dir, token, now),
        "revoke_share" => {
            let id = a.id.as_deref().ok_or_else(|| VaultError::bad_request("id is required"))?;
            crate::user_share_ops::revoke_share(&cfg, store, dir, token, id, now)
        }
        _ => crate::user_share_ops::shared_with_me(&cfg, store, dir, token, now),
    }
}

fn share_op(store: &Store, token: &Token, op: &str, a: &Args) -> Result<Value> {
    let action = match op {
        "share_create" => "create",
        "share_revoke" => "revoke",
        "share_list" => "list",
        _ => a.action.as_deref().unwrap_or("create"),
    };
    match action {
        "create" => {
            let path = need_path(a)?;
            // F13: a link on a mounted path is made by the owner, which returns its own URL.
            if peer::mounts::resolve_for(store, path).is_some() {
                return peer::viewer::share_create_on_mount(store, token, a);
            }
            share::create(store, token, path, a.expires_in_days, a.never.unwrap_or(false))
        }
        "revoke" => {
            let id = a.id.as_deref().ok_or_else(|| VaultError::bad_request("id is required"))?;
            // F13: `{id, path: "@alias/..."}` revokes a link that lives on the owner.
            if a.path.as_deref().and_then(|p| peer::mounts::resolve_for(store, p)).is_some() {
                return peer::viewer::share_revoke_on_mount(store, token, a);
            }
            share::revoke(store, token, id)
        }
        "list" => share::list(store, token),
        other => Err(VaultError::bad_request(format!("unknown share action '{other}'"))),
    }
}

/// Tool names exposed over MCP. Each is also a valid `/api/<op>` name.
pub const OPS: [&str; 21] = [
    "list",
    "find",
    "read",
    "search",
    "write",
    "edit",
    "delete",
    "delete_folder",
    "move",
    "backlinks",
    "whoami",
    "share_create",
    "share_revoke",
    "share_list",
    "list_hooks",
    "set_hook",
    "remove_hook",
    "test_hook",
    "list_note_schemas",
    "set_note_schema",
    "remove_note_schema",
];

/// Operations that change data or links, plus every share operation. They go to the audit log,
/// with their result (also on failure).
pub fn is_audited(op: &str) -> bool {
    matches!(
        op,
        "write" | "edit" | "delete" | "delete_folder" | "move" | "share" | "share_create" | "share_revoke" | "share_with" | "revoke_share"
    )
}

/// Record one operation in the audit log if it is audited. `via` is `token:<label>`. Reads
/// are logged according to `reads` (`audit_reads` in the config): not at all, aggregated per
/// token and address and minute, or one line each.
#[allow(clippy::too_many_arguments)]
pub fn audit(
    data_dir: &Path,
    token: &Token,
    via: &str,
    op: &str,
    a: &Args,
    result: &Result<Value>,
    ip: &str,
    reads: AuditReads,
) {
    let read_op = audit::READ_ACTIONS.contains(&op);
    if !is_audited(op) && !(read_op && reads != AuditReads::Off) {
        return;
    }
    let code = match result {
        Ok(_) => "ok",
        Err(e) => e.code(),
    };
    // Private homes: a path inside any user's home is logged as `<user>/(private)`.
    let red = |p: &String| token.private.redact(p);
    let path = match (&a.path, &a.to) {
        (Some(from), Some(to)) if op == "move" => format!("{} -> {}", red(from), red(to)),
        (Some(p), _) if a.never == Some(true) && matches!(op, "share" | "share_create") => {
            format!("{} [never expires]", red(p))
        }
        (Some(p), _) => red(p),
        _ => a.id.as_ref().map(red).unwrap_or_default(),
    };
    let ev = audit::Event { action: op, actor: &token.user, via, path: Some(&path), result: code, ip };
    if read_op && reads == AuditReads::All {
        audit::record_full(data_dir, &ev);
    } else {
        audit::record(data_dir, &ev);
    }
}
