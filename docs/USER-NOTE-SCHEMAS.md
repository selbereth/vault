# Note rules per user

Each user can set note rules for folders in their own home: which frontmatter fields a note must
have, and which ones the server fills in. The server's own rules (`[[note_schema]]` in `vault.toml`)
keep working as before and win over these.

## Where they live

One file per user: `schemas/<user>.toml` in the data dir. The server writes it; nobody edits it by hand.
The owner is the user the file belongs to, so a user cannot set rules for anyone else. Files are written
atomically with mode 600, under a lock. A file made for a user who was deleted and created again under
the same name is ignored (its `user_created_at` does not match). A disabled user's rules still apply,
so writes into their home stay checked.

## Managing them

| Where | How |
|---|---|
| API / MCP | `list_note_schemas`, `set_note_schema` (argument `schema`), `remove_note_schema` (argument `folder`) |
| Web | `/account/schemas` (form and a Remove button per rule) |

- Listing works with any token of the user. Setting and removing need a full-access token (or the web
  session) with a readwrite grant. Narrowed and read-only tokens are refused.
- A rule is keyed by its folder: saving a folder that already has a rule replaces it.
- The folder must be inside the user's home (`<user>/...`, or the home itself). `""` (the whole vault)
  and other homes are refused.
- Fields: `name`, `kind` (`text`, `date`, `bool`, `choice`), `required` (default false), `values` (choice
  only), `default` (filled in when the field is missing; a date default may be `today`). `stamp_author`
  names a field the server fills with the writer's name and refuses to have forged.
- `enforce` is not accepted: a user rule always enforces.
- Web form: one field per line as `name | kind | required | values | default`.

## Limits

20 rules per user, 20 fields per rule. Both are reported by `list_note_schemas`.

## How the rules combine

A write to `<user>/...` is checked in this order (`status::check_layered`):

1. The server rules from `vault.toml`, as before. They fill in their defaults and stamps.
2. The owner's rule for the longest folder that covers the path (if any). Its checks run on the result of step 1.

The owner's rule only adds requirements:

- A name the server enforces (its `stamp_author` or one of its fields) is skipped in the user's rule. The
  server's definition wins, so a user cannot make a server-required field optional or change a server default.
- A user rule cannot switch a server rule off.

Every writer into the home is checked: the owner, and anyone the owner has let in (a share, a delegated
peer). A write by someone other than the owner gets a short error that names the failing field only, with
no options or defaults. The owner gets the full message.

A note moved into a folder with the owner's rule must already meet it (the move does not change the note,
and nothing is moved when it fails). Server rules are not checked on moves (unchanged from before).

## Unreadable and stale files

- If the owner's file cannot be read, writes into the whole home are refused with a message that does not
  show the parser's text. The owner sees the problem in `list_note_schemas` (`error`). `remove_note_schema`
  (any folder) moves the file aside to `<user>.toml.unreadable-<time>` (kept), and the rules stop applying
  until new ones are set. Other homes are not affected.
- A rule whose folder is outside the owner's home is never applied, even if someone edits the file by hand.

## Code

`server/src/schemas.rs` (file, validation, lookup, redaction), `server/src/schema_ops.rs` (the three operations),
`server/src/schemas_view.rs` (the page), `server/src/status.rs` (`check_layered`, `check_move_in`), the move
check in `server/src/store.rs` (`move_note_if`). Tests: `server/tests/it/schemas_users.rs`, route rows in
`routes.rs`. Audit actions: `note_schema.set`, `note_schema.remove`, `note_schema.web_set`, `note_schema.web_remove`.
