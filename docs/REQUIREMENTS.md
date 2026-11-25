# mac-secrets requirements

Collected from the project owner's requests, 2026-11-24. Each requirement has
an ID, its source, and acceptance criteria. Where the owner's wording was
short and the implementation had to interpret it, that is marked
**Interpretation**.

Sources: **[R]** original request, **[F1]** first follow-up (Touch ID for
writes, rename, clipboard, import, Terraform), **[F2]** session injection,
**[F3]** projects confirmation, **[F4]** web UI, **[F5]** per-environment unlock
policies, **[F6]** remote access with passkeys and devices, **[Rev]** derived from the independent code review (not owner-requested, accepted as quality requirements).

## 1. Core: Go rewrite of ks

**REQ-1 Go rewrite with ks command parity** [R]
Rewrite [loteoo/ks](https://github.com/loteoo/ks) (88-line bash script) in Go
as the `mac-secrets` CLI, keeping command parity where it makes sense.
- Commands: `init`, `add <key> [value]`, `update <key> [value]`, `show <key>`,
  `cp <key>`, `rm <key>`, `ls`, `help` (aliases are fine).
- Key names: letters, digits, dots, dashes, underscores; same error text as ks
  ("Specify a key of letters, digits, dots, dashes and underscores.").
- Value input: argument, else hidden prompt on a TTY, else stdin read byte for byte.
- `show` prints the exact bytes; adds a trailing newline only when stdout is a TTY.
- `add` on an existing key fails and keeps the old value; `update` on a missing
  key fails; `cp` of a missing key leaves the clipboard untouched.
- `ls` prints names one per line when piped (fzf-friendly).
- `version` is not a command.

**REQ-2 Random generation** [R]
Generate random secret values (ks users piped `openssl rand -hex 32`).
- `add`/`update`/`set` accept a generate option with length and charset (hex,
  base64, alnum, ascii, numeric); a standalone generator prints a value without storing it.

## 2. Projects and environments

**REQ-3 Projects and environments in SQLite** [R][F3]
Group secrets by project and environment (e.g. `myapp` / `dev`, `staging`,
`prod`), replacing ks's multiple keychains.
- Create, list, remove and switch projects and environments.
- A saved current context (project + environment) is the default target.
- Flags override per command (`-p/--project`, `-e/--env`, also `-p project/env`),
  and environment variables override the saved context.
- A fresh database works without setup (default project/environment).
- Removing a project or environment that still holds secrets needs explicit confirmation (`--force`).

## 3. Authentication

**REQ-4 Touch ID / password to reveal** [R]
Revealing or copying a value requires macOS LocalAuthentication
`LAPolicyDeviceOwnerAuthentication` (Touch ID, with the account password as fallback).
- `show`, `cp`, `export`, `run` (and any other path that decrypts a value
  for output) prompt before decrypting unless a timed read grant is valid (REQ-18).
- Listing names, hints, timestamps and history never prompts.
- A refused or cancelled prompt reveals nothing and exits non-zero with a message.
- Auth sits behind an interface so tests don't need Touch ID.

**REQ-5 Touch ID for changing or removing secrets** [F1]
Owner: "update and remove should require Touch ID."
- `update` and `rm` prompt before changing anything.
- **Interpretation** (applied consistently): every operation that changes or
  destroys an existing value prompts once per command: `update`, `set` on an
  existing key, `rm` (one prompt for several keys), `rename`, `env rm` /
  `project rm` when secrets would be lost, `import` that overwrites. Adding a
  brand-new key does not prompt.
- A refused prompt changes nothing (data and audit log unchanged).

**REQ-6 Hardware-backed Keychain access control deferred** [F1]
Owner has no Apple Developer ID yet. Keychain items with `SecAccessControl`
user presence (which need a signed binary with entitlements) are out of scope
for now; the README must explain the current model (the auth gate is enforced
by mac-secrets) and the upgrade path.

## 4. Storage, hints and history

**REQ-7 Encrypted storage** [R]
Secret values are encrypted at rest; the design choice is justified in the README.
- Chosen design: AES-256-GCM ciphertext in SQLite under a per-database master
  key stored in the login Keychain. Pure-Go SQLite driver. Migrations.
- DB at `~/Library/Application Support/mac-secrets/secrets.db`, overridable
  by environment variable (and flag).
- Clean layout (`cmd/`, `internal/...`) with unit tests for store and crypto.

**REQ-8 Three-character plaintext hint** [R]
Store the first 3 characters of each secret in plaintext so `ls` can show e.g.
`sk-…` without authenticating. The README documents this deliberate leak.
- **Interpretation** (owner did not object): values shorter than 8 characters
  get no hint; `--no-hint` disables it per secret.
- **Owner decision** (2026-11-24): generated values (CLI `-g`, web UI
  Generate) never get a hint; typed, pasted and imported values keep it.

**REQ-9 Timestamps, soft delete and history** [R]
- Each secret keeps `created_at`, `updated_at`, `deleted_at` (soft delete).
- An append-only history/audit table records add, update and remove events
  (plus reveals and renames).
- A `history` command shows it; `ls` shows timestamps (and removed secrets on request).

## 5. Follow-up features

**REQ-10 Rename** [F1]
Rename a secret within its environment. Fails if the old name is missing or
the new name exists. Keeps the value and created_at. History shows the rename
under both names.

**REQ-11 Clipboard auto-clear** [F1]
`cp` clears the clipboard after a delay (default 45 s, configurable, 0
disables) and only if the clipboard still holds the copied value (nothing
copied since). The clearing helper never receives the secret.
Clipboard managers are asked not to record it (concealed marker).

**REQ-12 .env import with modern syntax** [F1]
Import secrets from `.env` files supporting modern dotenv syntax (export
prefix, comments, inline comments, single/double/backtick quotes, multiline
values, escapes, CRLF, BOM). Import is all-or-nothing; existing keys abort
unless overwrite/skip is chosen; a dry run exists. What `export` writes,
`import` reads back unchanged.

**REQ-13 Terraform support** [F1]
Owner: "it can also support Terraform secrets."
- **Interpretation**: export as `.tfvars` (and JSON), import string values
  from `.tfvars` / `.tfvars.json`, and pass secrets to Terraform as
  `TF_VAR_<name>` environment variables (`--prefix`, `--lowercase`, `--tf`).

**REQ-14 Session injection** [F2]
Owner: inject all secrets of an environment into the session, then run e.g.
`pnpm dev` or `terraform plan` and "everything continues to work"; "if I close
that session, it should all go".
- One Touch ID prompt loads every secret of the selected environment.
- Later commands in that session see them; closing the session removes them;
  nothing is written to disk.
- **Interpretation**: two forms. `mac-secrets shell` opens a subshell (exit or
  close to unload); `mac-secrets inject` / `eject` work in the current shell via
  a one-time hook (`eval "$(mac-secrets hook zsh)"`). `--tf` also adds
  `TF_VAR_` copies. zsh and bash; fish not yet.

**REQ-17 Web UI** [F4]
Owner: a web app to manage everything above (projects, environments,
secrets, history), including copying a secret to send or share it.
- **Interpretation**: a local UI built into the binary (`mac-secrets ui`),
  not a hosted service. Listens on 127.0.0.1 only, single-use login link,
  Host/Origin/CSRF checks, strict security headers, idle shutdown.
- Feature parity with the CLI: projects/environments, secrets (add, generate,
  update, set, rename, remove, reveal, copy), import/export, history, status.
- Touch ID rules are the same as the CLI (REQ-4, REQ-5); the UI adds no bypass.
- Sharing: copy via the concealed, auto-clearing clipboard; reveal in the page
  (auto-hides); optional browser-clipboard copy (not auto-cleared); export
  download.

**REQ-18 Per-environment read unlock policies** [F5]
Owner: "environments where I want approval every time" vs "unlock for a long
time ... another command can request unlock, I unlock it and it continues";
"read-only access for a while, then it automatically locks itself again".
- Every environment defaults to `always` (one prompt per read command), or
  permits timed grants from 1 minute to 24 hours.
- **Owner decision** (2026-11-24): `timed` is a shortcut for the default
  duration of 4 hours; any custom duration (1m-24h) can be set instead. The first read prompts once,
  continues after approval, and subsequent reads are silent until expiry.
- Grants are HMAC-SHA256 authenticated with an HKDF-SHA256 subkey of the
  master key, bound to the key ID, grant ID, environment ID and names, and
  timestamps. Forgery, timestamp edits, cross-environment/database copies and
  clock rollback before the grant start cannot bypass authentication.
- Every use verifies the current policy, expiry and revocation. A shorter
  policy invalidates grants exceeding it. New grants and reveal audit events
  commit atomically; a refused prompt or audit failure reveals nothing.
- Policy changes and mutations of existing values always prompt. Policy
  changes revoke previous grants. Explicit `unlock [--for duration]` prompts
  even if already unlocked; it cannot exceed the policy. `lock [--all]`
  revokes grants without prompting. CLI and web JSON API share these rules.
- Environment tables and status show policy and verified unlock expiry;
  piped environment listings retain their existing format. History records
  `env.policy`, `env.unlock`, `env.lock`, and marks silent reads as unlocked.
- While unlocked, any process running as the user can read that environment
  through mac-secrets. README explains this trade-off and an AI agent flow.

**REQ-19 Remote access with passkeys and devices** [F6]
Owner (2026-11-25): use passkeys in the browser, not only Touch ID on the Mac,
and reach the same secrets from a VPS or over the network, coordinated with
share links, probably through Cloudflare Tunnel. Owner delegated the open
choices; the defaults below were chosen and the alternatives documented in
docs/REMOTE-ACCESS.md.
- One public listener (`serve --public-url`, loopback only, for any tunnel)
  shared with share links; it never serves the admin UI.
- Per-environment opt-in (`env remote on`, Touch ID; off without a prompt).
- Passkeys are added only through one-time links created after Touch ID;
  login and every step-up require user verification; a fresh passkey
  confirmation replaces Touch ID for reveals and unlocks.
- Devices are pre-authorized on the Mac (Touch ID), sign every request, and
  receive values sealed to their own key; they read only timed environments
  while unlocked. Nothing remote opens a Touch ID sheet.
- Passkeys, devices, links and the remote switch are HMAC-bound to the
  master key; revocation never prompts; every remote read is audited.
- **Interpretation**: passkeys are an authentication check like Touch ID, not
  a decryption key; PRF key slots are documented as the follow-up.

## 6. Quality requirements

**REQ-15 Process and verification** [R]
- `go build`, `go vet`, `go test ./...` pass; sensible commits on `main`; no push.
- Tests never prompt for Touch ID, never write to the real clipboard, and never
  touch the user's real database or Keychain (except an opt-in Keychain test).
- The README states what was and was not verified by hand.

**REQ-16 Robustness** [Rev]
- Concurrent use of one database never loses or orphans the master key.
- Writes can't land in the wrong environment if an environment is removed and recreated concurrently.
- Database paths with URI metacharacters work; database files are owner-only (0600).
- Exports are safe to `source` in a shell (no command execution or expansion).
- Output write failures (disk full) are errors, not silent success.

## Out of scope / deferred

- Signed binary and `SecAccessControl`-protected master key (REQ-6).
- fish shell support for `inject`/`eject`.
- Sync between machines (remote access reads through the Mac; PRF key slots for an offline copy are a documented follow-up).
