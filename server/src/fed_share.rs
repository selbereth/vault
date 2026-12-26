//! Owner-side rules for sharing a path of a home with `name@host` (SHARING-PLAN S15).
//!
//! There is no push: the owner cannot put a folder on another server. A share starts as an offer
//! (`access::offers::offer_blocking`), which uses `check_share` below, and the `PeerGrants` row is
//! written only when the recipient accepts it. That keeps the choice with the person receiving it.
//! The row is written with `granted_by = owner`, so only the owner can list or revoke it, and a
//! share cannot be re-shared.

use std::path::Path;

use crate::{
    access::AccessStore,
    config::{allows, home_owner, Access, Config, Grant, Token},
    error::{Result, VaultError},
    paths,
    peer::{
        ops::{valid_grantee, PeerGrant, PeerGrants},
        registry::{PeerStatus, Registry},
    },
};

/// The row's owner, when it is a share made by a local user.
fn is_owner_row(g: &PeerGrant, owner: &str) -> bool {
    g.delegated && g.granted_by.as_deref() == Some(owner)
}

/// May `caller` share `path` with `grantee` (`name@host`)? Returns the owner name and the
/// normalized path. The server need not be known yet; a revoked or half-paired one is refused.
#[allow(clippy::too_many_arguments)]
pub fn check_share(
    cfg: &Config,
    data_dir: &Path,
    caller: &Token,
    path: &str,
    grantee: &str,
    access: Access,
    expires_at: Option<u64>,
    now: u64,
) -> Result<(String, String)> {
    // The owner name is stored exactly as the config spells it (effective_grants looks it up
    // case-sensitively).
    let owner = cfg.user(&caller.user).filter(|u| u.is_active()).map(|u| u.name.clone()).ok_or_else(|| VaultError::forbidden("only an active user can share"))?;
    let folder = paths::normalize(path)?;
    if home_owner(cfg, &folder) != Some(owner.as_str()) {
        return Err(VaultError::forbidden("only the owner of a home can share a path of it"));
    }
    if caller.private.blocks(&folder) || !allows(&caller.grants, &Grant { folder: folder.clone(), access: Access::Read }) {
        return Err(VaultError::forbidden("this login or token does not reach that path"));
    }
    // F1: handing data out needs readwrite on the path, the same rule as public links.
    if !allows(&caller.grants, &Grant { folder: folder.clone(), access: Access::ReadWrite }) {
        return Err(VaultError::forbidden("sharing a path needs a readwrite grant covering it"));
    }
    if access == Access::ReadWrite && !cfg.access.allow_readwrite {
        return Err(VaultError::forbidden("readwrite sharing with other servers is switched off on this server"));
    }
    if !valid_grantee(grantee) {
        return Err(VaultError::bad_request("grantee must be name@host"));
    }
    let host = grantee.rsplit_once('@').map(|(_, h)| h).unwrap_or_default();
    if Registry::load(data_dir)?.peer(host).is_some_and(|p| !matches!(p.status, PeerStatus::Active | PeerStatus::Introduced)) {
        return Err(VaultError::forbidden("that server is revoked or not fully paired here"));
    }
    if !exists_in_notes(data_dir, &folder) {
        return Err(VaultError::not_found("no such file or folder in your home"));
    }
    if expires_at.is_some_and(|e| e <= now) {
        return Err(VaultError::bad_request("expires_at is in the past"));
    }
    Ok((owner, folder))
}

/// Revoke one of the caller's own shares. Another user's row, or an admin grant, reads as
/// `not_found`. Revoking twice keeps the first time.
pub fn revoke_peer_share(data_dir: &Path, caller: &Token, id: &str, now: u64) -> Result<()> {
    let store = AccessStore::open(data_dir)?;
    let _g = store.lock()?;
    let mut table = PeerGrants::load(data_dir)?;
    if !table.grants.iter().any(|g| g.id == id && is_owner_row(g, &caller.user) && crate::store::access_for(caller, &g.folder).is_some()) {
        return Err(VaultError::not_found("no such share"));
    }
    table.revoke(id, now)?;
    table.save(data_dir)
}

/// The caller's own shares to peer users, revoked and expired ones included.
pub fn list_peer_shares(data_dir: &Path, caller: &Token) -> Result<Vec<PeerGrant>> {
    Ok(PeerGrants::load(data_dir)?.grants.into_iter().filter(|g| is_owner_row(g, &caller.user) && crate::store::access_for(caller, &g.folder).is_some()).collect())
}

/// `folder` exists under `<data>/notes` and resolves inside it (no symlink out).
fn exists_in_notes(data_dir: &Path, folder: &str) -> bool {
    let root = data_dir.join("notes");
    match (std::fs::canonicalize(&root), std::fs::canonicalize(root.join(folder))) {
        (Ok(r), Ok(p)) => p.starts_with(r),
        _ => false,
    }
}
