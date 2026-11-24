# The Local store: values, the KEK and the admin CLI

This page says how a Local key's value is
stored, who can write it, and what that does and does not protect against.

## Which case are you in

Two setups use this page. Their commands differ in two settings — **who runs them** and **where the KEK is** — and the installed forms also pass `--env-file /etc/vbcdx-keyhole/default/keyhole.env`, which the hand-run examples on this page omit.

- **A hand-run store** — the examples on this page: the CLI runs as the **`keyhole`** user, and `keyhole kek generate` makes the KEK at the path you give it (`/etc/keyhole/kek` below).
- **An installed service** — the service the installer sets up: the same commands run as **`vbcdx-keyhole`**, and `root` is refused (`not owned by this user (uid 0)`). The installer has **already made the KEK** at **`/var/lib/vbcdx-keyhole/default/kek`**, so **do not run `kek generate`** there: `vbcdx/docs/keyhole-server.md`, in its KEK section, says the same and names that path as the one the service uses.

Where the two differ, the text marks the installed-service form. Everything else — the commands, the rows they write, the checks — is identical, because both are the same store.

## The org id: the control plane's

Every row Keyhole resolves belongs to an org, and that org must be **the
control plane's own org id** (`org_…`): vbcdx-control asserts that id on every
resolve, and Keyhole finds nothing under any other. It's the id, not the slug
(`acme`) that sits next to it. Read it on the control plane's host, as
the `vbcdx-control` user (`--instance`/`--instance-dir` as for every command).
These are the control plane CLI's commands (`vbcdx-control`), not the `keyhole`
binary's: `keyhole` has no `bootstrap` and no `sidecars`, and its own
`orgs create --org … --name …` (below) is a different command from the control
plane's:

- `bootstrap --org NAME` printed it when it made the org, as `data.org.id`;
  `orgs create` printed it as `data.id`.
- Later, with a sidecar enrolled in the org: `sidecars list --org SLUG` (the slug
  works here) prints the id as `org` on each sidecar.

Use that id for `--org` below. One Keyhole can hold several orgs; each
resolves only under its own id. If you import rows in bulk instead,
`docs/examples/example-litellm.json` uses `org_example`: replace it with yours
(every `org_id`, and the `orgs` row's `id`) before you `keyhole load --file` it.

## Setting up a tool, step by step

Every row a resolve needs is made with a command; nothing has to be written by
hand. Run them on the Keyhole host, as the user Keyhole runs as. Each one is
audited.

```sh
sudo install -d -m 0700 -o keyhole -g keyhole /etc/keyhole            # once, as root
keyhole kek generate --out /etc/keyhole/kek                          # once
keyhole orgs create --org org_… --name "Acme"                        # the control plane's org id
keyhole workspaces create --org org_… --ws ws_agents --name "Agents"
keyhole keys create --org org_… --key k_chat --name "chat gateway key"
some-secret-source | keyhole keys put --org org_… --key k_chat --kek-file /etc/keyhole/kek
keyhole tools create --org org_… --tool t_chat --file chat.json      # or --file - for stdin
keyhole grants create --org org_… --ws ws_agents --tool t_chat --grant gr_chat --slot api_key=k_chat
keyhole members add --org org_… --ws ws_agents --sub usr_…           # who the grant covers
keyhole members list --org org_… --ws ws_agents                      # check them
keyhole grants enable --org org_… --grant gr_chat                    # only now does it resolve
```

Two things to know before you run the block above, because both are checked as the **service user**, not as you:

- **`--file` is opened by the user the CLI runs as.** `tools create --file` reads a spec and `load --file` reads a fixture, and both are opened as **`keyhole`** in the hand-run layout and as **`vbcdx-keyhole`** on an installed service, so the file **and every directory on its path** must be readable by that user. A spec under a `0700` home directory is refused, and the error names the file, not the user — the obvious wrong read is "the path is wrong" or "the tool is broken":

  ```
  $ runuser -u vbcdx-keyhole -- keyhole tools create --org org_… --tool t_chat --file /root/tools/chat.json
  keyhole: --file: open /root/tools/chat.json: permission denied
  rc=1
  ```

  Make a readable copy in one step instead of loosening the home directory (`sudo` because the copy must be owned by the service user, `0640` so there is no world-readable copy):

  ```
  sudo install -m 0640 -o vbcdx-keyhole -g vbcdx-keyhole chat.json /var/lib/vbcdx-keyhole/chat.json
  runuser -u vbcdx-keyhole -- keyhole tools create --org org_… --tool t_chat --file /var/lib/vbcdx-keyhole/chat.json
  ```

  `--file -` reads the spec from standard input instead, which needs no file permission at all.
- **`--kek-file` must be the KEK the values will be read with.** In the hand-run layout that is the file `kek generate` wrote (`/etc/keyhole/kek` below). On an installed service it is the installer's `/var/lib/vbcdx-keyhole/default/kek` — a KEK you generate yourself makes values the service cannot open.


`chat.json` is the tool's definition:

```json
{
  "internalName": "chat",
  "displayName": "Chat gateway",
  "description": "",
  "baseUrl": "https://chat.example.com",
  "actions": [
    {"id": "a_models", "method": "GET", "path": "/v1/models", "summary": "List models", "inputs": []},
    {"id": "a_chat", "method": "POST", "path": "/v1/chat/completions", "summary": "Chat", "inputs": []}
  ],
  "slots": [{"id": "s_api", "name": "api_key", "location": "header", "field": "Authorization", "scheme": "Bearer"}],
  "perMinute": 30,
  "timeoutMs": 60000
}
```

- **The definition is checked as a sidecar would check it**, and refused
  otherwise, both by `tools create`/`publish` and by `keyhole load`:
  - `baseUrl` is `https://HOST[:PORT][/BASE]`, with no userinfo, query,
    fragment, `%`, `\`, spaces or trailing `/`;
  - an action is `GET`, `POST`, `PUT`, `PATCH` or `DELETE` and a path of
    unreserved characters or `{name}` segments, with no `..`;
  - a slot is a `header`, its `field` a header name the sidecar doesn't set
    itself (not `Host`, `Cookie`, `Content-Type` …), its `scheme` empty,
    `Bearer`, `Basic` or `Token`;
  - `timeoutMs` is 100–120000 and `perMinute` 1–100000.
  An error names the field, never what you wrote, so a token pasted into a URL
  isn't repeated back. (An unknown field in a spec is named, as a key name,
  never with its value.) A host must be a DNS name or a canonical dotted-quad
  or bracketed IPv6 address: a name whose last label is all digits
  (`2130706433`, `127.1`, `0177.0.0.1`) is refused, as the sidecar refuses it.
- **A spec never sets `privateAllow`.** Creating or publishing a tool never
  widens where it may reach. `keyhole tools private-allow` does that, as its own
  step, once the tool is published.
- **`tools publish` makes the next version** from a new spec, and every
  enabled grant that isn't pinned to a version uses it at its next resolve.
  The same definition again changes nothing. **Publishing never moves a key
  to another destination silently:**
  - on the same host (host and port), the new version keeps the tool's
    `privateAllow`;
  - on another host, it **drops** `privateAllow` (set it again with
    `tools private-allow` if the new host needs it), and if enabled grants
    follow the tool, it refuses until you pass `--move-grants`, after checking
    them with `grants list`.
  The output and the audit row say how many enabled grants use the new
  version.
- **A grant starts disabled.** `grants create` checks that each slot is the
  tool's and that its key is an active key of the same org, in an active
  workspace of that org. `grants enable` is the step that turns it on, after
  `members list` shows who it will reach.
- `keyhole load --file` still imports rows in bulk (an existing org's
  fixture, say), with the same definition check; nothing above needs it.

## Writing a value

Values come in one way only: on standard input to `keyhole keys put`, on
the host Keyhole runs on.

```sh
some-secret-source | keyhole keys put --org org_… --key k_chat --kek-file /etc/keyhole/kek
```

- **On an installed service, `--kek-file` is the installer's** `/var/lib/vbcdx-keyhole/default/kek`: `runuser -u vbcdx-keyhole -- keyhole --env-file /etc/vbcdx-keyhole/default/keyhole.env keys put --org org_… --key k_chat --kek-file /var/lib/vbcdx-keyhole/default/kek`. Generating a second KEK here stores a value the service cannot open, so `keys verify` below is the check that catches it.

- `keys put` reads the value from a pipe or file. It refuses a terminal, so a
  value is never typed where it echoes, and it has no flag or argument that
  takes a value. One trailing newline (`\n` or `\r\n`) is dropped; nothing else
  is changed. Values are 1 byte to 64 KiB.
- Each put stores the next version and marks the previous one superseded. The
  key's address points at the new version.
- The audit log records "value written (version N)" for the key, with actor
  `system` / `keyhole-cli`. It never records the value or its length.
- No read says how long a value is: a put clears `keys.length`, the column
  `GetKey` and `ListKeys` return. `local_key_values.length` is kept for the
  resolution path; no query returns it, and the ciphertext beside it already
  shows the length (plus 16) to anyone who can read the database.
- Two puts of one key at the same moment can't both land: the second gets
  "another put … ran at the same time" and stores nothing.
- `keyhole keys verify --org org_… --kek-file /etc/keyhole/kek [--key KEY]`
  checks that every current Local value opens with this KEK, for example
  after restoring a backup, without reading any of them. Each value is
  opened in memory and cleared at once. It prints only `ok: N of N values
  open (N keys without a value)`, or exits 1 with `failed: K of N …` and the key ids that don't
  open. It also exits 1 when it opened nothing (`nothing verified: …`, for
  a mistyped organization or a restored store without its values): a
  check that opened no value proves nothing. A store error is reported as
  that error, not as a value that doesn't open. Never a value, its length
  or its version; key ids are not secret. It opens the store
  **read-only** and runs no migration, so it never changes what it checks:
  a store not at exactly this release's schema is refused ("read it with
  the keyhole release that wrote it"). It runs only where no
  interface but loopback is up, and refuses otherwise. Run it in a context
  with no network:

  ```sh
  systemd-run --pipe --wait -p PrivateNetwork=yes -p ProtectSystem=strict -p LimitCORE=0 \
    --setenv=DATABASE_URL='postgres:///keyhole?host=<socket directory>' \
    keyhole keys verify --org org_… --kek-file /etc/keyhole/kek
  ```

  or in a container with no NIC, on a host with swap off (a value is in
  memory while it is checked). Notes:
  - A transient unit doesn't inherit the shell's environment, so pass every
    setting it needs with `--setenv` (above), `DATABASE_URL` included.
  - Under `PrivateNetwork=yes` a Postgres reached over TCP is unreachable;
    give `DATABASE_URL` a unix-socket host instead (`host=` above).
  - A SQLite store in WAL mode needs its `-shm` file: a read-only open
    creates `-wal` and `-shm` next to the store when that directory is
    writable, and fails when it isn't (as under `ProtectSystem=strict`)
    and they don't exist yet.
  - Accepted risk: `clear` wipes the value's buffer, but copies made by
    the AES key schedule and the Go runtime can't be wiped and stay until
    that memory is reused.
- `keyhole load` writes non-secret rows from a fixture (organizations,
  workspaces, agents, stores, key rows, tools, grants). It refuses accounts,
  sessions, tokens, issuer keys, audit rows and every value table.
- There is no HTTP route for any of this. Writing a value or a grant can't be
  reached from the network.

## How a value is stored

`local_key_values.envelope` = `{alg, nonce, ciphertext, aad, dek {wrapped, kmsKeyRef}}`:

1. A fresh 256-bit data key (DEK) per value encrypts it with AES-256-GCM.
2. The KEK wraps the DEK with AES-256-GCM. Only the wrapped DEK is stored.
3. Both layers authenticate the same additional data: the tag
   `keyhole-local-v1`, then org, key and version, each as a 4-byte
   big-endian length and its bytes (so ids containing any byte can't
   collide). An envelope copied onto another key's row, organization or
   version does not open.
4. `kmsKeyRef` is `file:` plus 16 hex digits of SHA-256 over the KEK. It names
   the KEK without revealing it.

Every failure to open returns the same error, so a failure doesn't say which
check failed.

## The KEK file

`keyhole kek generate` writes 32 random bytes, base64, to a new file
(O_EXCL, mode 0600), and removes the file if the write fails. `LoadKEK`
opens the file first, with `O_NOFOLLOW` (a symlink is refused) and
`O_NONBLOCK` (a FIFO can't hang it), then checks what it opened: a regular
file, no group or other permission bit, owned by the user running Keyhole.
Checking the open file, not the path, means a file swapped in between can't
skip the checks. It reads at most 64 bytes. So `keys put` runs as that user
(`runuser -u keyhole -- keyhole keys put …`).

## What this protects against, and what it doesn't

| Threat | Covered? |
|---|---|
| A database dump or a copy of the database file, without the KEK | **Yes.** Values are ciphertext; the KEK is not in the database. |
| A row's envelope moved to another key, org or version | **Yes.** The AAD binds it; it fails to open. |
| A value leaking through the admin API, the CLI output, logs or audit | **Yes, by test**: a canary over every output of the put/load paths and every table they write. |
| Someone with root, or the `keyhole` user, on the Keyhole host | **No.** They can read the KEK and the database together. |
| **A backup of the whole guest or host (a VM or container image)** | **No.** The backup holds the KEK file and the ciphertext together, so anyone who can read the backup can open every value. |
| A malicious or compromised control plane ("Resolve and sealing", below) | **No.** |

**Because of the whole-guest backup row, the file KEK is for test keys
only** (a budget-capped key you can afford to lose). Before any production key
goes in, the KEK must move to a KMS (OpenBao) or be kept off
the guest, so a guest backup no longer holds both halves.

## Resolve and sealing

On a resolve, the sidecar asks for a value over the tunnel. The Keyhole server
returns it sealed to a fresh X25519 key that the sidecar generates for that
one request. This keeps the value out of the control plane's memory, logs
and traces as it relays the reply, and it needs no registered sidecar key
for v1.

It does **not** protect against a malicious control plane. vbcdx-control
mints the `Vbcdx-Assertion` that names the agent and the sidecar, and rule 2
trusts it, so a control plane that lies can request the value with its own
ephemeral key. A registered per-sidecar key that the control plane can't
substitute is later work.
