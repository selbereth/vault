# Change hooks

Vault can call a webhook when notes in chosen folders change. Each user sets their own hooks;
an admin's hooks work the same way, with one difference (destinations, below).

## Where they live

One file per user: `hooks/<user>.toml` in the data dir. The server writes it; nobody edits it
by hand. The owner is the user the file belongs to, so a user can never set or change another
user's hooks. A file for a user who is disabled or was deleted (and made again later) is not
used. Files are written atomically with mode 600, under a lock.

```toml
[[hook]]
name = "mail-from-bob"           # unique for this user
folders = ["bob/shared/to-alice"]   # full paths; "" is everything
events = ["created"]             # created, updated, deleted, moved; leave out for all
match = "*.md"                   # optional glob on the full path
skip_users = ["alice"]           # ignore changes made by these users
debounce_secs = 60               # at least 10 for non-admins
max_per_hour = 20                # at most 60 for non-admins; further changes wait

[hook.action]
type = "webhook"
url = "https://example.com/hook"
headers = { x-example = "1" }
secret_headers = { authorization = "Bearer ..." }   # stored here; listings show only the names
body = { text = "{count} note(s) {events}: {paths}" }
```

## Managing them

- MCP and API: `list_hooks`, `set_hook` (an object `hook` with the fields above; `secret_headers`
  left out on an update keeps the stored ones), `remove_hook` (`name`), `test_hook` (`name`).
- Web: `/account/hooks` (add or replace by name, Test, Remove). Same rules as `/account/shares`
  (signed-in session, CSRF field, same origin). Secrets are typed once; an empty secret box on a
  save keeps the stored ones.
- Operator: `vault hook list --data DIR` shows every user's hooks; `vault hook test NAME --data DIR`
  sends one made-up change now. If two users have a hook with that name, it says so and sends nothing.

Who may use them: the web session or a full-access token. A read-only token, or one narrowed to
some folders, is refused (listing too, since it shows folder names). Setting, removing and testing
also need a readwrite grant. A hook is saved with its owner's grants and only ever hears of notes the
owner can read (private homes and shares included).

## Secrets

Secret header values (tokens) are never stored in plain text.

- Typed in on the website: `/account/hooks/secret/<name>` (sign in first; it returns there).
  Only the header names are shown. `set_hook` and `list_hooks` return the link in `secret_link`
  (built from `[peer] host`, never from the request's Host header). Give the link to the user; the
  agent should not ask for the value in chat.
- `required_secrets` (names) holds a hook back until each value is set. Its status says which are missing.
- Sealed with AES-256-GCM (ring). Each value has its own random nonce, and its associated data is
  the owner, hook name and header name, so a value cannot be moved to another hook or header.
- The key is 32 random bytes in the file named by `VAULT_SECRET_KEY_FILE`, which should live outside
  the data dir (see `docker-compose.example.yml`: mount it separately). Without the variable it is
  `<data>/keys/hooks.key`, and the server logs a warning to move it.
- The key is created only when no sealed value exists yet. If it is missing or wrong, only the hooks
  that need it are switched off (status `locked`); their ciphertext is kept and no new key is made.
  Restore the same key file to bring them back.
- Back up the key file, separately from the data dir. Lose it and the sealed secrets are gone: type
  them in again on the website.
- Limit: anyone who can read both the data dir and the key (root on the host, or the container with
  both mounted) can decrypt the secrets. The encryption protects the data dir on its own, such as a
  backup copied without the key.
- Plain values found at startup (for example from an edited file) are sealed then. Nothing secret
  is written to the logs or to error messages.

## Limits and destinations

- Non-admin owners: at most 20 hooks; debounce at least 10 s; at most 60 calls per hour; destinations
  must be public. Private, loopback, link-local, shared (100.64/10), documentation and other reserved
  addresses, `localhost` and single-label names are refused. Admins may use any address.
- The address is checked where the connection is made, not only when the hook is saved: a name that
  resolves to a private address is not connected to. No redirects are followed.
- Test sends: one every 10 s and 10 an hour per user. The reply holds only `sent` and the HTTP status.
- Not allowed in any hook: a server file path (no `secret_headers_file`), an `owner` field, the
  `host` / `content-length` / `transfer-encoding` / `connection` / `upgrade` / `keep-alive` / `te` /
  `trailer` / `proxy-*` headers, and URLs with a user name or password.

## Migration from `hooks.toml`

Earlier versions kept one `hooks.toml` (operator-edited). At startup it is split into the user
files once: every hook is kept, the old file is renamed `hooks.toml.migrated-<unix time>`, and a
`secret_headers_file` is read and its headers are stored sealed in the owner's file, so that hook keeps
working. The old backup names the headers file but holds no secret values. The headers file itself
still holds the plain text: the server reports it in the log and does not delete it. Check it and
delete it yourself.
If anything in the old file cannot be moved (a bad owner, an unreadable secret file, a name that
already exists in the user's file), nothing is written and `hooks.toml` stays where it is. The log says why.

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

## Example: start a Claude cloud scheduled task on new mail

```toml
[[hook]]
name = "mail-from-bob"
folders = ["bob/shared/to-alice"]
events = ["created"]
skip_users = ["alice"]

[hook.action]
type = "webhook"
url = "https://api.anthropic.com/v1/claude_code/routines/<trig_id>/fire"
headers = { anthropic-version = "2023-06-01" }
secret_headers = { authorization = "Bearer <token>" }
body = { text = "New mail: {paths}" }
```

## Adding another kind of action

Add a variant to `Action` in `server/src/hooks.rs`, check it in `check`, and run it in `deliver`.
Matching, debounce, rate limit and retries are shared.
