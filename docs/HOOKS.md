# Change hooks

Vault can call a webhook when notes in chosen folders change. Hooks are listed in
`hooks.toml` in the data dir (next to `vault.toml`). No file means no hooks. Only someone with
access to the server's files can add one. The file is read again on each change, so edits need
no restart (the first time a server gets this feature does).

```toml
[[hook]]
name = "example"                 # unique
owner = "alice"                    # the hook only hears of notes this user can read
folders = ["projects", "bob/shared/to-alice"]   # full paths; "" is everything
events = ["created", "updated"]  # created, updated, deleted, moved; leave out for all
match = "*.md"                   # optional glob on the full path
skip_users = ["alice"]             # ignore changes made by these users
debounce_secs = 60               # collect changes this long after the first, then send once
max_per_hour = 20                # further changes wait

[hook.action]
type = "webhook"
url = "https://example.com/hook"             # https or http, LAN addresses allowed
headers = { x-example = "1" }
secret_headers_file = "hooks/example.headers" # "Name: value" lines, for tokens
body = { text = "{count} note(s) {events}: {paths}" }
```

## Body

Without `body`, the request is:

```json
{"hook": "example", "changes": [{"event": "created", "path": "@bob/x.md", "actor": "bob"}]}
```

With `body`, any JSON shape can be built. In its strings `{hook}`, `{count}`, `{paths}`,
`{events}` and `{actors}` are replaced, and a string that is exactly `"{changes}"` becomes the
list above. Note contents are never sent.

## Paths and events

- Paths in the request are as the owner would use them: `@user/...` inside another user's home.
- A move into the watched folders counts as `created`, out of them as `deleted`, within them as
  `moved` (with `from`).
- Watch the real path (`bob/...`), not the `@bob/...` form.

## Delivery

- A network error, 429 or 5xx is retried after 10 s, 30 s, 2 min and 10 min, then dropped. Other
  answers are not retried. Redirects are not followed. The log says what was sent or dropped.
- A retry can reach the receiver twice, so the receiver should cope with repeats.
- Pending changes are in memory: a restart loses them.
- Only changes made through Vault (API, MCP, web) are seen, not files edited on disk, and not the
  server's own access-request notes.
- Two hooks whose agents answer each other can loop: `skip_users` covers only your own side, and
  `max_per_hour` bounds the rest.

## Check it

```sh
vault hook list --data DIR
vault hook test NAME --data DIR   # sends one made-up change now; prints the HTTP status
```

## Example: start a Claude cloud scheduled task on new mail

```toml
[[hook]]
name = "mail-from-bob"
owner = "alice"
folders = ["bob/shared/to-alice"]
events = ["created"]
skip_users = ["alice"]

[hook.action]
type = "webhook"
url = "https://api.anthropic.com/v1/claude_code/routines/<trig_id>/fire"
headers = { anthropic-version = "2023-06-01" }
secret_headers_file = "hooks/mail-from-bob.headers"   # Authorization: Bearer <token>
body = { text = "New mail: {paths}" }
```

## Adding another kind of action

Add a variant to `Action` in `server/src/hooks.rs`, check it in `load`, and run it in `deliver`.
Matching, debounce, rate limit and retries are shared.
