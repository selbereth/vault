//! Who last wrote or moved a note, kept by the server on the file itself (extended attribute
//! `user.vault.last_edit`). It is file metadata, not note text: no note operation can set it, and
//! frontmatter does not feed it. The name is the authenticated principal: a local user, or
//! `name@host` for another server's user (that server's signature covers the name).
//!
//! The value holds the checksum of the content it was made for. A file changed behind the
//! server's back reports nobody rather than the wrong person, as does one copied without its
//! attributes (back up with `tar --xattrs` or `rsync -X`).

use std::path::Path;

use serde::Serialize;

pub const ATTR: &str = "user.vault.last_edit";

/// What callers see. Both fields are absent when the server does not know.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct LastEdit {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_edited_by: Option<String>,
    /// RFC 3339.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_edited_at: Option<String>,
}

/// Mark `file` as written by `user`. A filesystem without attributes only loses the name.
pub fn mark(file: &Path, sha256: &str, user: &str, now: u64) {
    if let Err(e) = xattr::set(file, ATTR, format!("{sha256}\n{now}\n{user}").as_bytes()) {
        eprintln!("vault: cannot record who wrote a note: {e}");
    }
}

pub fn clear(file: &Path) {
    let _ = xattr::remove(file, ATTR);
}

pub fn is_marked(file: &Path) -> bool {
    matches!(xattr::get(file, ATTR), Ok(Some(_)))
}

/// The mark on `file`, only if it was made for content with checksum `sha256`.
pub fn read(file: &Path, sha256: &str) -> LastEdit {
    let value = xattr::get(file, ATTR).ok().flatten().and_then(|v| String::from_utf8(v).ok());
    let mut parts = value.as_deref().unwrap_or("").splitn(3, '\n');
    match (parts.next(), parts.next().and_then(|t| t.parse().ok()), parts.next()) {
        (Some(sum), Some(at), Some(by)) if sum == sha256 => LastEdit { last_edited_by: Some(by.to_string()), last_edited_at: Some(crate::util::rfc3339(at)) },
        _ => LastEdit::default(),
    }
}
