//! Vault: single-server notes core. Markdown files on disk are the source of truth.
//!
//! - `paths`: client path normalization
//! - `config`: users, hashed agent tokens, grants (`vault.toml`)
//! - `store`: file operations, each checked against the caller's grants
//! - `http`: axum router, `POST /api/<op>` with bearer auth and typed JSON errors
//! - `auth`: users' passwords (argon2), login sessions, CSRF, login rate limits
//! - `hooks`: run a webhook when notes in watched folders change (`hooks/<user>.toml`)
//! - `schemas`: each user's own note rules for their home (`schemas/<user>.toml`)
//! - `share`: read-only share links (hashed secrets, expiry, revocation)
//! - `view`, `render`: human viewer and markdown rendering; `docs`: `/llms.txt`, `/skill.md`
//! - `audit`: append-only JSON-lines audit log

pub mod access;
pub mod admin_http;
pub mod admin_view;
pub mod api;
pub mod audit;
pub mod auth;
pub mod config;
pub mod docs;
pub mod edits;
pub mod error;
pub mod fed_share;
pub mod find;
pub mod hook_ops;
pub mod hook_secrets;
pub mod hooks;
pub mod hooks_view;
pub mod http;
pub mod mcp;
pub mod invites;
pub mod note;
pub mod paths;
pub mod peer;
pub mod render;
pub mod schema_ops;
pub mod schemas;
pub mod schemas_view;
pub mod share;
pub mod shares_view;
pub mod status;
pub mod store;
pub mod user_share_ops;
pub mod user_shares;
pub mod users_admin;
pub mod util;
pub mod view;
pub mod webtokens;

pub use error::{Result, VaultError};
