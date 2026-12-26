//! A user's own note rules (docs/USER-NOTE-SCHEMAS.md): `list_note_schemas`, `set_note_schema`,
//! `remove_note_schema`. The API, MCP and `/account/schemas` all call these functions.
//!
//! Every call acts on the token's own user; there is no way to name another owner. Listing works for
//! any token of an active user. Setting and removing need a full-access token (or the web session) with
//! a readwrite grant: a narrowed or read-only token is refused. A rule must be for a folder inside the
//! user's home. Caps: `MAX_RULES_PER_USER` rules and `MAX_FIELDS_PER_RULE` fields per rule.

use std::path::Path;

use serde::Deserialize;
use serde_json::{json, Value};

use crate::{
    api::Args,
    audit,
    config::{Access, Config, FieldKind, SchemaField, Token},
    error::{Result, VaultError},
    paths,
    schemas::{self, Stored, UserRule, MAX_RULES_PER_USER},
    store::{is_full_principal, Store},
};

/// Operation names (also the MCP tool names).
pub const TOOLS: [&str; 3] = ["list_note_schemas", "set_note_schema", "remove_note_schema"];

const FULL: &str = "note rules need the web session or a full-access token (not a narrowed or read-only one)";
const READ_ONLY: &str = "this token is read only: note rules can only be changed with a readwrite grant";

/// One rule as sent by the caller (`set_note_schema`'s `schema` argument, or the web form).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Spec {
    pub folder: String,
    #[serde(default)]
    pub stamp_author: Option<String>,
    #[serde(default)]
    pub fields: Vec<SchemaField>,
}

fn bad(m: impl Into<String>) -> VaultError {
    VaultError::bad_request(m)
}

/// Checks the caller and returns the owner's name and created_at.
fn gate(data: &Path, token: &Token, write: bool) -> Result<(String, Option<u64>)> {
    let cfg = Config::load(&data.join("vault.toml"))?;
    let user = cfg.user(&token.user).filter(|u| u.is_active()).ok_or_else(|| VaultError::forbidden("note rules belong to an active user"))?;
    if write {
        if !is_full_principal(&cfg, token) {
            return Err(VaultError::forbidden(FULL));
        }
        if !token.grants.iter().any(|g| g.access == Access::ReadWrite) {
            return Err(VaultError::forbidden(READ_ONLY));
        }
    }
    Ok((user.name.clone(), user.created_at))
}

fn via(token: &Token) -> String {
    if token.label.starts_with("session:") {
        token.label.clone()
    } else {
        format!("token:{}", token.label)
    }
}

fn record(data: &Path, action: &str, token: &Token, result: &str) {
    audit::record(data, &audit::Event { action, actor: &token.user, via: &via(token), path: None, result, ip: "-" });
}

fn code(r: &Result<Value>) -> &'static str {
    match r {
        Ok(_) => "ok",
        Err(e) => e.code(),
    }
}

/// Run one note-rule operation for an authenticated token. `a` holds `schema` (set) or `folder` (remove).
pub fn dispatch(store: &Store, token: &Token, op: &str, a: &Args) -> Result<Value> {
    let data = store.data_dir();
    match op {
        "list_note_schemas" => list(data, token),
        "set_note_schema" => save(data, token, a.schema.clone().ok_or_else(|| bad("schema is required: an object with folder, stamp_author and fields"))?),
        _ => remove(data, token, a.folder.as_deref().ok_or_else(|| bad("folder is required"))?),
    }
}

/// The caller's own rules: `{rules: [...], max_rules, max_fields, error?}`. `error` is set when the
/// stored file cannot be read (the rules then do not apply; set or remove to repair).
pub fn list(data: &Path, token: &Token) -> Result<Value> {
    let (owner, created_at) = gate(data, token, false)?;
    let (rules, error) = match schemas::stored(data, &owner, created_at) {
        Stored::Rules(f) => (f.rules, None),
        Stored::Unreadable => (Vec::new(), Some("the stored file cannot be read; remove_note_schema moves it aside")),
        Stored::Missing | Stored::Stale => (Vec::new(), None),
    };
    Ok(json!({
        "rules": rules.iter().map(view).collect::<Vec<_>>(),
        "max_rules": MAX_RULES_PER_USER,
        "max_fields": schemas::MAX_FIELDS_PER_RULE,
        "error": error,
    }))
}

/// Create or replace the rule for a folder (keyed by folder). Returns the saved rule.
pub fn save(data: &Path, token: &Token, raw: Value) -> Result<Value> {
    let r = save_inner(data, token, raw);
    record(data, "note_schema.set", token, code(&r));
    r
}

fn save_inner(data: &Path, token: &Token, raw: Value) -> Result<Value> {
    let (owner, created_at) = gate(data, token, true)?;
    let spec: Spec = serde_json::from_value(raw).map_err(|e| bad(format!("invalid schema: {e}")))?;
    let rule = schemas::validate(
        &owner,
        &UserRule { folder: spec.folder, stamp_author: spec.stamp_author, fields: spec.fields },
    )?;
    let saved = view(&rule);
    schemas::update(data, &owner, created_at, |file| {
        match file.rules.iter_mut().find(|r| r.folder == rule.folder) {
            Some(slot) => *slot = rule.clone(),
            None => {
                if file.rules.len() >= MAX_RULES_PER_USER {
                    return Err(bad(format!("you can have at most {MAX_RULES_PER_USER} note rules; remove one first")));
                }
                file.rules.push(rule.clone());
            }
        }
        Ok(())
    })?;
    Ok(json!({ "saved": saved }))
}

/// Remove the rule for a folder. If the stored file cannot be read, it is moved aside (kept) and
/// the rules stop applying to the home until new ones are set.
pub fn remove(data: &Path, token: &Token, folder: &str) -> Result<Value> {
    let r = remove_inner(data, token, folder);
    record(data, "note_schema.remove", token, code(&r));
    r
}

fn remove_inner(data: &Path, token: &Token, folder: &str) -> Result<Value> {
    let (owner, created_at) = gate(data, token, true)?;
    if let Stored::Unreadable = schemas::stored(data, &owner, created_at) {
        let moved = schemas::set_aside(data, &owner)?;
        return Ok(json!({ "removed": null, "moved_aside": moved }));
    }
    let folder = paths::normalize(folder)?;
    schemas::update(data, &owner, created_at, |file| {
        let before = file.rules.len();
        file.rules.retain(|r| r.folder != folder);
        if file.rules.len() == before {
            return Err(VaultError::not_found(format!("no note rule for folder '{folder}'")));
        }
        Ok(json!({ "removed": folder }))
    })
}

/// What the caller sees of a rule.
pub fn view(r: &UserRule) -> Value {
    json!({
        "folder": r.folder,
        "stamp_author": r.stamp_author,
        "fields": r.fields.iter().map(field_view).collect::<Vec<_>>(),
    })
}

fn field_view(f: &SchemaField) -> Value {
    json!({
        "name": f.name,
        "kind": match f.kind { FieldKind::Text => "text", FieldKind::Date => "date", FieldKind::Bool => "bool", FieldKind::Choice => "choice" },
        "required": f.required,
        "values": f.values,
        "default": f.default,
    })
}

/// MCP tool definitions for the three operations (listed for every token).
pub fn tool_defs() -> Vec<Value> {
    let rule_schema = json!({
        "type": "object",
        "description": "One rule for a folder inside your home: folder (e.g. \"you/projects\"; must be inside your home), stamp_author (optional frontmatter name the server fills with the writer's name and refuses to have forged), fields (up to 20: each {name, kind: text|date|bool|choice, required (default false), values (for choice), default (filled in when missing; a date default may be \"today\")}). Server rules still apply and win; your rules only add requirements. Rules apply to every writer into your home.",
        "additionalProperties": false
    });
    vec![
        json!({
            "name": "list_note_schemas",
            "description": "List the note rules you set for folders in your home, and any error that stops them applying.",
            "inputSchema": { "type": "object", "properties": { "project": { "type": "string", "description": "Accepted and ignored." } }, "required": [] }
        }),
        json!({
            "name": "set_note_schema",
            "description": "Create or replace the note rule for one folder in your home (keyed by folder). Notes written there must then have the fields; missing ones with a default are filled in. Needs a readwrite full-access token or the web session.",
            "inputSchema": { "type": "object", "properties": { "schema": rule_schema, "project": { "type": "string", "description": "Accepted and ignored." } }, "required": ["schema"] }
        }),
        json!({
            "name": "remove_note_schema",
            "description": "Remove the note rule for one folder in your home. If your stored rules file is unreadable, this moves it aside instead (the file is kept). Needs a readwrite full-access token or the web session.",
            "inputSchema": { "type": "object", "properties": { "folder": { "type": "string", "description": "The folder of the rule, as listed." }, "project": { "type": "string", "description": "Accepted and ignored." } }, "required": ["folder"] }
        }),
    ]
}
