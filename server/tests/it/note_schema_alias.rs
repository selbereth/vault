//! The old `[[inbox_schema]]` key still loads as `[[note_schema]]`.

use vault::config::Config;

const SCHEMA: &str = r#"
[[users]]
name = "sam"
role = "admin"
grants = [{ folder = "", access = "readwrite" }]
"#;

#[test]
fn inbox_schema_key_is_an_alias_of_note_schema() {
    let body = "\n[[KEY]]\nfolder = \"sam/mail\"\n";
    let old = Config::parse(&format!("{SCHEMA}{}", body.replace("KEY", "inbox_schema"))).unwrap();
    let new = Config::parse(&format!("{SCHEMA}{}", body.replace("KEY", "note_schema"))).unwrap();
    assert_eq!(old.note_schema.len(), 1);
    assert_eq!(old.note_schema[0].folder, "sam/mail");
    assert_eq!(new.note_schema.len(), 1);
}
