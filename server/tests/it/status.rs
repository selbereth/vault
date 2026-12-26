//! I3: schema-driven note-format check (`status.rs`, `[[note_schema]]` in vault.toml).
//! Temp dirs only.

use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU32, Ordering},
};

use vault::{
    config::{hash_token, Config},
    error::Kind,
    status::check_with,
    store::Store,
};

static N: AtomicU32 = AtomicU32::new(0);
const TOK: &str = "quinn-status-test-token-0123456789abcdef";
const TODAY: &str = "2026-12-13";

/// Data dir with user `quinn` (readwrite on everything) and the given extra config text.
fn setup(extra: &str) -> (PathBuf, Store, vault::config::Token) {
    let d = std::env::temp_dir().join(format!("vault-status-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("notes")).unwrap();
    let cfg = format!(
        "[[users]]\nname = \"quinn\"\ngrants = [{{ folder = \"\", access = \"readwrite\" }}]\n\n[[tokens]]\nlabel = \"n\"\nuser = \"quinn\"\nsha256 = \"{}\"\ngrants = [{{ folder = \"\", access = \"readwrite\" }}]\n\n{extra}",
        hash_token(TOK)
    );
    fs::write(d.join("vault.toml"), cfg).unwrap();
    let store = Store::open(&d).unwrap();
    let t = Config::load(&d.join("vault.toml")).unwrap().authenticate(TOK).unwrap();
    (d, store, t)
}

fn stored(d: &PathBuf, rel: &str) -> String {
    fs::read_to_string(d.join("notes").join(rel)).unwrap()
}

fn reason(e: &vault::error::VaultError) -> String {
    e.details.as_ref().and_then(|d| d["reason"].as_str()).unwrap_or("").to_string()
}

#[test]
fn configured_schema_fills_stamps_and_defaults() {
    let (d, s, t) = setup(MAILRULES);
    s.write(&t, "mail/to-morgan/a.md", "hello\n", false, None).unwrap();
    let text = stored(&d, "mail/to-morgan/a.md");
    assert!(text.starts_with("---\nfrom: quinn\ndate: "), "{text}");
    assert!(text.contains("\ntype: fyi\nurgent: false\n---\nhello\n"), "{text}");
    // Existing frontmatter keeps its lines; only the missing ones are added.
    s.write(&t, "mail/to-morgan/b.md", "---\ntitle: T\ntype: todo\nurgent: true\ndate: 2026-01-02\n---\nbody\n", false, None).unwrap();
    let text = stored(&d, "mail/to-morgan/b.md");
    assert_eq!(text, "---\ntitle: T\ntype: todo\nurgent: true\ndate: 2026-01-02\nfrom: quinn\n---\nbody\n");
    // A write that is already complete is stored byte for byte.
    let full = "---\nfrom: quinn\ndate: 2026-01-02\ntype: question\nurgent: false\n---\nq\n";
    s.write(&t, "mail/to-morgan/c.md", full, false, None).unwrap();
    assert_eq!(stored(&d, "mail/to-morgan/c.md"), full);
}

#[test]
fn spoofed_from_and_bad_values_are_invalid_with_a_reason() {
    let (d, s, t) = setup(MAILRULES);
    let e = s.write(&t, "mail/to-morgan/x.md", "---\nfrom: morgan\n---\nhi\n", false, None).unwrap_err();
    assert_eq!(e.kind, Kind::BadRequest);
    assert!(reason(&e).contains("'morgan'") && reason(&e).contains("'quinn'"), "{e:?}");
    let e = s.write(&t, "mail/to-morgan/x.md", "---\ntype: gossip\n---\nhi\n", false, None).unwrap_err();
    assert!(reason(&e).contains("valid options: status, question, todo, fyi"), "{e:?}");
    let e = s.write(&t, "mail/to-morgan/x.md", "---\nurgent: yes\n---\nhi\n", false, None).unwrap_err();
    assert!(reason(&e).contains("valid options: true, false"), "{e:?}");
    let e = s.write(&t, "mail/to-morgan/x.md", "---\ndate: tomorrow\n---\nhi\n", false, None).unwrap_err();
    assert!(reason(&e).contains("ISO date"), "{e:?}");
    let e = s.write(&t, "mail/to-morgan/x.md", "---\ntype: fyi\nno closing line\n", false, None).unwrap_err();
    assert!(reason(&e).contains("never closed"), "{e:?}");
    assert!(!d.join("notes/mail/to-morgan/x.md").exists(), "a refused write stores nothing");
}

#[test]
fn edit_and_append_are_checked_too() {
    let (d, s, t) = setup(MAILRULES);
    s.write(&t, "mail/to-morgan/e.md", "---\ntype: todo\n---\nbody\n", false, None).unwrap();
    let ck = s.read(&t, "mail/to-morgan/e.md").unwrap().checksum;
    let e = s.edit(&t, "mail/to-morgan/e.md", "type: todo", "type: nonsense", Some(&ck)).unwrap_err();
    assert!(reason(&e).contains("valid options"), "{e:?}");
    assert!(stored(&d, "mail/to-morgan/e.md").contains("type: todo"));
    s.edit(&t, "mail/to-morgan/e.md", "type: todo", "type: question", Some(&ck)).unwrap();
    s.write(&t, "mail/to-morgan/e.md", "more\n", true, None).unwrap();
    assert!(stored(&d, "mail/to-morgan/e.md").ends_with("body\nmore\n"));
}

#[test]
fn notes_outside_the_configured_folders_are_untouched() {
    let (d, s, t) = setup(MAILRULES);
    let odd = "---\nfrom: whoever\ntype: gossip\nurgent: maybe\n---\nfine\n";
    s.write(&t, "projects/x.md", odd, false, None).unwrap();
    assert_eq!(stored(&d, "projects/x.md"), odd);
    s.write(&t, "mailish/y.md", "plain\n", false, None).unwrap();
    assert_eq!(stored(&d, "mailish/y.md"), "plain\n");
    // Inside the folder, a non-markdown path is not a note and is left alone.
    assert_eq!(check_with(&[], "mail/to-morgan/data.txt", "plain\n", "quinn", TODAY).unwrap(), None);
}

/// The rules the old built-in default applied (no built-in default exists any more).
const MAILRULES: &str = r#"
[[note_schema]]
folder = "mail"
stamp_author = "from"

[[note_schema.field]]
name = "date"
kind = "date"
default = "today"

[[note_schema.field]]
name = "type"
kind = "choice"
values = ["status", "question", "todo", "fyi"]
default = "fyi"

[[note_schema.field]]
name = "urgent"
kind = "bool"
default = "false"
"#;

const WILD: &str = r#"
[[note_schema]]
folder = "tickets"
stamp_author = "reporter"

[[note_schema.field]]
name = "severity"
kind = "choice"
values = ["low", "high", "sev1"]
required = true

[[note_schema.field]]
name = "opened"
kind = "date"
default = "today"

[[note_schema.field]]
name = "customer"
kind = "text"
required = true

[[note_schema.field]]
name = "escalated"
kind = "bool"
default = "false"
"#;

#[test]
fn a_wildly_different_schema_replaces_the_mail_rules() {
    let (d, s, t) = setup(WILD);
    // The built-in mail rules are gone: the config has its own entries.
    s.write(&t, "mail/to-morgan/z.md", "---\nfrom: someone else\ntype: gossip\n---\nok\n", false, None).unwrap();
    assert!(stored(&d, "mail/to-morgan/z.md").starts_with("---\nfrom: someone else"));
    // New rules apply to `tickets/`.
    let e = s.write(&t, "tickets/1.md", "---\ncustomer: acme\n---\nx\n", false, None).unwrap_err();
    assert!(reason(&e).contains("'severity' is required"), "{e:?}");
    let e = s.write(&t, "tickets/1.md", "---\nseverity: medium\ncustomer: acme\n---\nx\n", false, None).unwrap_err();
    assert!(reason(&e).contains("valid options: low, high, sev1"), "{e:?}");
    let e = s.write(&t, "tickets/1.md", "---\nseverity: low\ncustomer: acme\nreporter: eve\n---\nx\n", false, None).unwrap_err();
    assert!(reason(&e).contains("'reporter'"), "{e:?}");
    s.write(&t, "tickets/1.md", "---\nseverity: sev1\ncustomer: acme\n---\nx\n", false, None).unwrap();
    let text = stored(&d, "tickets/1.md");
    assert!(text.contains("reporter: quinn\n") && text.contains("escalated: false\n") && text.contains("opened: 20"), "{text}");
    assert!(!text.contains("type:"), "{text}");
    // Pure check with a fixed date.
    let cfg = Config::load(&d.join("vault.toml")).unwrap();
    let out = check_with(&cfg.note_schema, "tickets/2.md", "---\nseverity: low\ncustomer: c\n---\n", "quinn", TODAY).unwrap().unwrap();
    assert_eq!(out, "---\nseverity: low\ncustomer: c\nreporter: quinn\nopened: 2026-12-13\nescalated: false\n---\n");
}

#[test]
fn enforce_false_turns_the_checks_off() {
    let (d, s, t) = setup("[[note_schema]]\nfolder = \"mail\"\nenforce = false\n");
    let odd = "---\nfrom: forged\ntype: gossip\n---\nx\n";
    s.write(&t, "mail/to-morgan/f.md", odd, false, None).unwrap();
    assert_eq!(stored(&d, "mail/to-morgan/f.md"), odd);
    s.write(&t, "mail/to-morgan/g.md", "bare\n", false, None).unwrap();
    assert_eq!(stored(&d, "mail/to-morgan/g.md"), "bare\n");
}

#[test]
fn a_more_specific_entry_overrides_and_config_changes_apply_without_restart() {
    let (d, s, t) = setup("[[note_schema]]\nfolder = \"mail\"\nstamp_author = \"from\"\n\n[[note_schema]]\nfolder = \"mail/open\"\nenforce = false\n");
    s.write(&t, "mail/open/a.md", "bare\n", false, None).unwrap();
    assert_eq!(stored(&d, "mail/open/a.md"), "bare\n");
    s.write(&t, "mail/b.md", "bare\n", false, None).unwrap();
    assert_eq!(stored(&d, "mail/b.md"), "---\nfrom: quinn\n---\nbare\n");
    // Edit the config file: the next write follows the new rules, same Store.
    let path = d.join("vault.toml");
    let text = fs::read_to_string(&path).unwrap().replace("stamp_author = \"from\"", "stamp_author = \"author\"");
    fs::write(&path, text).unwrap();
    s.write(&t, "mail/c.md", "bare\n", false, None).unwrap();
    assert_eq!(stored(&d, "mail/c.md"), "---\nauthor: quinn\n---\nbare\n");
}

#[test]
fn schema_config_round_trips_and_bad_config_is_refused_with_options() {
    let (d, _s, _t) = setup(WILD);
    let cfg = Config::load(&d.join("vault.toml")).unwrap();
    assert_eq!(cfg.note_schema.len(), 1);
    cfg.save(&d.join("vault.toml")).unwrap();
    let again = Config::load(&d.join("vault.toml")).unwrap();
    assert_eq!(again.note_schema, cfg.note_schema);
    let bad = |extra: &str| Config::parse(&format!("[[note_schema]]\nfolder = \"x\"\n{extra}")).unwrap_err().message;
    let m = bad("[[note_schema.field]]\nname = \"a\"\nkind = \"number\"\n");
    assert!(m.contains("text") && m.contains("date") && m.contains("bool") && m.contains("choice"), "{m}");
    let m = bad("[[note_schema.field]]\nname = \"a\"\nkind = \"choice\"\n");
    assert!(m.contains("needs `values`"), "{m}");
    let m = bad("[[note_schema.field]]\nname = \"a\"\nkind = \"choice\"\nvalues = [\"x\"]\ndefault = \"y\"\n");
    assert!(m.contains("valid options: x"), "{m}");
    let m = bad("[[note_schema.field]]\nname = \"a\"\nkind = \"text\"\n[[note_schema.field]]\nname = \"a\"\nkind = \"text\"\n");
    assert!(m.contains("listed twice"), "{m}");
}
