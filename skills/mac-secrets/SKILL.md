---
name: mac-secrets
description: Use the user's mac-secrets vault (a macOS CLI secrets manager unlocked with Touch ID) to find, use, store and rotate API keys, tokens, passwords and other credentials without exposing them. Use whenever a task needs a secret or environment variable such as an API key, DATABASE_URL or token, when running a command that needs credentials, when the user mentions mac-secrets, .env files, Terraform variables or "my secrets", or when you would otherwise ask the user to paste a credential.
---

# mac-secrets

`mac-secrets` stores secrets per **project** and **environment** (`myapp/dev`,
`myapp/prod`) in an encrypted database on the user's Mac. Reading a value
shows a **Touch ID / password sheet on the user's screen**, and the command
waits until the user answers. Listing names never prompts.

The goal is to get secrets into the programs that need them **without the
values entering your context, the transcript, files in the repo or shell
history**.

Full reference: `man mac-secrets` (if installed) or `mac-secrets <command> --help`.

## Rules

1. **Never print a value into your context.** Don't run `show` or `export` and read
   the output. Hand secrets to programs
   with `run` (best), or pipe `show` into the consumer
   (`mac-secrets show KEY | consumer`) so the value never reaches your output.
   If you ever see a plaintext value, don't repeat it, and tell the user.
2. **Never put a value on a command line.** `add KEY value` lands in shell
   history and `ps`. Pipe it in from the program that produced it, or
   generate it with `-g`. The arguments of the program `run` starts are kept
   in the activity log (redacted only by pattern), so pass credentials to it
   as injected variables, never as arguments.
3. **Always pass the target explicitly**: `-p project/env`. Don't run `use`
   (it changes the user's default for every later command) unless asked.
4. **Say before you trigger a prompt.** Tell the user which command will
   show a sheet and why ("this will ask for Touch ID to read
   `myapp/dev` for `npm run migrate`"). Batch: one `run` with several `-k`
   keys is one prompt; several `show` calls are several prompts.
5. **"Authentication canceled" means no.** Don't retry in a loop. Stop and
   ask the user what they want.
6. **Don't change security settings on your own**: `env policy --unlock`,
   `unlock`, `rm`, `rename`, `update`, `project rm`, `env rm`, `--force` and
   `import --overwrite` need the user's request. You may always run `lock`
   (it never prompts and only reduces access).
7. **Never write secrets to files in the repo.** `export > .env` only when
   the user asks, to a path that is gitignored, and say it is plaintext.
   Prefer `run` over writing files.

## Find out what exists (never prompts)

```sh
command -v mac-secrets        # installed? if not, ask the user where it is
mac-secrets status            # db, saved context, active env, policy, unlock, Touch ID availability
mac-secrets project ls        # project names
mac-secrets -p myapp env ls   # environment names
mac-secrets env ls --all      # every project/env
mac-secrets -p myapp/dev ls   # secret names, one per line
mac-secrets -p myapp/dev ls -L    # table: NAME HINT CREATED UPDATED
mac-secrets -p myapp/dev env policy   # "always", "timed (4h)" or a duration
mac-secrets -p myapp/dev history -n 20
mac-secrets -p myapp/dev history -v -n 20   # who ran what, from where
mac-secrets history --all --json -n 0       # everything, for analysis
```

Piped output (which is what you get) is plain names, one per line; add `-L`
for the table. Hints are the first 3 characters (`sk-…`) and tell you the
*kind* of credential; they are not the value.

If several environments could fit, list them and ask instead of guessing,
especially before anything touches `prod`.

## Use secrets

```sh
# Run a command with secrets as environment variables (one prompt)
mac-secrets -p myapp/dev run -- npm run migrate
mac-secrets -p myapp/dev run -k DATABASE_URL -k REDIS_URL -- ./script.sh
mac-secrets -p myapp/dev run -k PGPASSWORD -- psql -h db.internal -U app

# A tool that only takes the value as an argument: expand it inside the child.
# Single quotes keep your shell from expanding it; the value is still visible in ps.
mac-secrets -p myapp/dev run -k DATABASE_URL -- sh -c 'psql "$DATABASE_URL" -c "select 1"'

# Terraform: lowercased TF_VAR_ names
mac-secrets -p infra/prod run --prefix TF_VAR_ --lowercase -- terraform plan
mac-secrets -p infra/prod run --tf -- terraform plan   # also adds TF_VAR_<lowercase>

# Layer several environments with one prompt; a later -e wins on shared keys
mac-secrets -p myapp -e shared -e dev run -- npm start
mac-secrets -p myapp -e dev,infra/shared run -k DATABASE_URL -k AWS_KEY -- ./script.sh

# Pipe one value straight into a consumer that reads stdin
mac-secrets -p myapp/dev show GH_TOKEN | gh auth login --with-token
mac-secrets -p myapp/dev show NPM_TOKEN | docker login -u me --password-stdin
```

- `run` passes every secret in the environment unless you give `-k`; prefer
  `-k` with just the keys the command needs.
- `run` supervises the child process (preserving exact exit status and
  `128+signal` semantics) and enforces two deterministic leak-protection layers:
  1. **Pre-execution Shell AST & interpreter guard** (runs before Touch ID):
     hard-blocks environment dumps (`env`, `printenv`, `export -p`, `declare -p`,
     bare `set`, `/proc/*/environ`), secret-referencing sinks/redirections/obfuscation
     pipelines (`echo $SECRET`, `> /tmp/...`, `| base64`/`xxd`/`od`/`tr`/`rev`/`sed`),
     and interpreter env-exfiltration (`python3 -c`, `node -e`, `awk ENVIRON`, `jq env`).
     Opaque inline interpreter payloads and temp/untracked scripts are escalated
     (blocked in agent sessions unless overridden with `--allow-escalated`).
     Legitimate project commands (`psql "$DATABASE_URL"`, `curl -H "Authorization: Bearer $API_KEY" ... | jq .id`,
     `terraform plan`, `npm run ...`, `python3 -m pytest`, tracked project scripts) are allowed.
  2. **Deterministic output scrubber**: streams stdout and stderr through a
     sliding-window redactor replacing injected values (`>= 6` bytes) in raw,
     base64, hex, URL-encoded, and JSON-escaped forms with `[REDACTED:KEY]`.
     Use `--redact-mode=fail` to kill the child immediately on leak; `--no-redact`
     and `--no-guard` are audit-logged overrides (`guard.override`) — only use them
     when the user explicitly asks.
- Inside detected AI agent sessions (`AI_AGENT`, `CLAUDECODE`, etc.), `show`,
  `cp`, `export`, `shell`, and `__inject-script` are blocked by default (requiring `--allow-agent`,
  audit-logged). Always prefer `run`.
- Several `-e` entries (repeated or comma-separated, each `env` or
  `project/env`) are layered in order for `run` and `export`, with a single
  prompt for all of them. Don't chain one `mac-secrets run` inside another.
  Overridden key names are noted on stderr. `-k` keys need to exist in at
  least one of the environments. Commands that act on one environment (`show`,
  `ls`, `add`, …) reject a list.
- `show` adds no trailing newline when piped.
- Prefer stdin or environment variables over arguments when the consumer
  supports them; arguments are visible in `ps`.

`shell`, `inject` and `eject` are for the user's interactive terminal; don't
use them from an agent.

## AWS SSO (zero `~/.aws` files on disk)

Environments can be bound to an AWS IAM Identity Center (SSO) session, account
and role. When bound, `mac-secrets -p <proj> -e <env> run -- <cmd>` enforces
the environment's unlock policy, automatically vends or refreshes short-lived
STS credentials under a per-session local lock, and injects
`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`,
`AWS_REGION`, and `AWS_SDK_LOAD_CONFIG=0` directly into `<cmd>` with no
`~/.aws/config`, `~/.aws/credentials`, or `~/.aws/sso/cache` files.

```sh
# Check binding, local session and STS cache state (never prompts)
mac-secrets -p myapp/prod aws-sso status
mac-secrets aws-sso status --all

# Run AWS commands using the bound role
mac-secrets -p myapp/prod run -- aws sts get-caller-identity

# Setup / re-authentication (user runs in browser)
mac-secrets aws-sso login <session> --start-url <url> --region <sso-region>
mac-secrets -p myapp/prod aws-sso bind --session <session> --account <12-digit-id> --role <role> --region <region>
mac-secrets -p myapp/prod aws-sso unbind
```

If `run` exits with `AWS SSO session "<session>" expired. Run: mac-secrets aws-sso login <session>`,
ask the user to re-authenticate in their browser rather than retrying in a loop.

- **Existing static `AWS_*` keys:** When an environment is bound to AWS SSO, `run` strips shadowed static and ambient `AWS_*` credential/profile/region vars (before `--tf`/`--prefix` expansion) so stale static keys never leak alongside fresh STS credentials. `aws-sso bind` prints any shadowed keys and the `rm` command to clean them up. When layering `-e`, a later environment with explicit static `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY` overrides an earlier AWS SSO binding.
- **Multi-Mac sync:** AWS SSO sessions, STS caches, and bindings stay strictly per Mac (never uploaded to R2 so rotating OAuth refresh tokens never collide); log in and bind on each Mac separately.

## Receive and share

Use `receive <link>` when the user gives you a share link. Pipe the value
straight to the consumer or use `-p project/env receive --save <link>` if the
user wants it in the vault. `share [key...]` shares one or several distinct
keys; `share --all` shares every secret in the selected environment, with
keys sorted and the project/environment as its title. Do not combine keys
with `--all`. Only share secrets when the user explicitly asks to share them
with someone. Show the link and generated password
only to the user and keep both out of logs. Tell the user to send them
through different channels. Sharing always requires fresh Touch ID / owner
authentication, even while the environment is timed-unlocked. Expiry is
1s–24h; notes are limited to 500 Unicode characters. Shares contain at most
500 secrets, each at most 1 MiB, with at most 4 MiB of combined values.
Empty environments fail before authentication. `share --json` returns
`url`, `password`, `expires_at`, `count`, and ordered `names`.

Prefer piping the full link into `receive` (or `receive -`) to keep its
fragment key out of process arguments and shell history. For a protected
link on nonterminal stdin, supply the link on the first line and password on
the next; for positional links, the first stdin line is the password. Keep
both out of logs. Loopback links require `receive --allow-local` or
`MAC_SECRETS_ALLOW_LOCAL_SHARE=1`; public HTTPS is the default policy.
Single-secret receives print raw bytes; bundles print quoted dotenv lines.
Binary bundle values require `--save` instead of stdout. Formatting or output
failures release the claim. `receive --save` validates all names and checks
all conflicts before writing. On a conflict, it releases the claim and prints
no plaintext; retry with `--overwrite` to replace existing values, or select
a different `-p`/`-e`. `--overwrite` requires `--save`. Single-secret shares can
also use `--as NEW_NAME`; bundles reject `--as` and release the claim, even
when a whole-environment share contains only one secret. A failed release
produces a warning.
Web UI receiving permits loopback with `ui --share-tunnel none` or the same
environment variable. Closing a browser tab leaves UI shares running;
revoking them or stopping the local `mac-secrets ui` process closes them.

## Store and generate secrets

```sh
# Generate a new random secret (no prompt, never shown, no hint stored)
mac-secrets -p myapp/dev add SESSION_SECRET -g                 # 32 alphanumerics
mac-secrets -p myapp/dev add JWT_KEY -g -c hex -l 32           # like openssl rand -hex 32
mac-secrets -p myapp/dev add PIN -g -c numeric -l 6

# Store a value another program produced, without seeing it
some-cli create-token --json | jq -j .token | mac-secrets -p myapp/dev add SERVICE_TOKEN

# Load a .env (preview first; new keys never prompt)
mac-secrets -p myapp/dev import --dry-run .env
mac-secrets -p myapp/dev import .env
```

- **Always give a value source** (`-g`, a pipe, or a file). With no value and
  no terminal, `add`/`set`/`update` read stdin to the end: an empty stdin
  stores an empty secret, and an open one hangs.
- Use `jq -j` / `printf %s` so no stray newline is stored: values are stored
  byte for byte.
- `add` fails if the key exists; adding new keys never prompts. `update`, and
  `set` of an existing key, always prompt — only with the user's go-ahead.
- Add `--no-hint` for short or human-chosen values.
- Key names: letters, digits, `.`, `-`, `_`.
- `import` aborts on any existing key unless `--skip-existing` (safe) or
  `--overwrite` (prompts once; needs the user's go-ahead). Formats: dotenv,
  JSON, `.tfvars`, `.tfvars.json`; `--strip-prefix TF_VAR_` on the way in.
- `mac-secrets generate -l 24` prints a random value without storing it —
  but then it is in your context; prefer `add -g`.

## Prompts and unlocks

| Prompts | Commands |
|---|---|
| never | `status`, `ls`, `history`, `project ls`, `env ls`, `env policy` (show), `add`/`set` of a new key, `import` of new keys, `import --dry-run`, `generate`, `lock` |
| per read policy | `show`, `cp`, `export`, `run` |
| always | `update`, `set` of an existing key, `rename`, `rm`, `import --overwrite`, `unlock`, `env policy --unlock`, removing a non-empty project/env |

Each environment has a read policy:

- `always` (default): every read command prompts once.
- `timed` (4h) or a duration (`1m`–`24h`): the first read prompts to unlock
  the environment, then reads from any process are silent until it expires.

`status` and `env ls -L` show whether an environment is unlocked and until
when. If the user wants you to work unattended, suggest they set up an
agent environment themselves (these prompt, so the user runs or approves
them):

```sh
mac-secrets -p myapp env add ai                 # copy only what the agent needs into it
mac-secrets -p myapp/ai env policy --unlock 1h
mac-secrets -p myapp/ai unlock                  # or let the first read unlock it
mac-secrets lock --all                          # when done; no prompt
```

When your task is finished, offer to run `mac-secrets lock` for any
environment you unlocked.

## Sync between Macs

The vault may be synced with the user's other Macs (`mac-secrets sync status`
says; it never prompts or touches the network). Commands sync on their own:
reads apply the other Mac's changes first and writes upload when they finish,
so you don't need to run anything extra.

- `sync status`, `sync conflicts` and `sync now` are safe to run.
- **Never print or handle the codes.** `sync setup`, `sync join`, `sync code`,
  `sync rotate`, `key export` and `key import` produce or read a connection
  code or the master key, which are credentials for the whole vault. Tell the
  user the command and let them run it in their own terminal.
- `sync resolve`, `sync leave` and `sync agent uninstall` change what the user
  keeps; only on request.
- A value can change between two of your commands because it was edited on
  the other Mac. If `status` shows `Master key  missing`, values can't be read
  on this Mac until the user runs `mac-secrets key import`.

## Errors

| Message (stderr, exit 1) | Meaning / what to do |
|---|---|
| `Authentication canceled` | The user declined or the sheet failed. Nothing changed. Ask; don't retry. |
| `Secret "X" in p/e: not found.` | Check `ls` for the right name and environment. |
| `Secret "X" in p/e: already exists.` | Use a new name, or ask before `update`. |
| `Project "p" has several environments (a, b): pick one …` | Pass `-p p/env`. |
| `Project "p": not found.` | `project ls`; ask before creating projects. |
| `specify a key of letters, digits, dots, dashes and underscores.` | Rename the key. |
| `p/e asks for Touch ID on every read; change it with: …` | `unlock` on an `always` environment. Each read prompts; changing the policy is the user's call. |
| `unlock duration must be between 1m and the policy (…)` | `unlock --for` longer than the policy allows. |
| `This command uses one environment, got 2 (…)` | Only `run`, `export`, `shell`, `inject`, `unlock`, `lock` and `status` take several `-e`; pass one. |
| `The master key isn't on this Mac yet: …` | The vault is synced but this Mac can't read values. The user runs `key export` on the other Mac and `key import` here. |
| `Sync log gap: …` / `… cannot be opened with this sync key …` | Sync stopped because a record is missing or was altered. Tell the user; don't try to fix it. |

If `status` shows `Authentication: unavailable` (for example
over SSH with no GUI session), reads and protected writes cannot succeed;
tell the user.

## Environment variables

`MAC_SECRETS_PROJECT` / `MAC_SECRETS_ENV` select the target like `-p`/`-e`
(flags win); `MAC_SECRETS_ENV` may be a comma-separated list. `MAC_SECRETS_DB` and `MAC_SECRETS_KEYCHAIN_SERVICE` choose a
different vault — don't set them unless the user asks. Inside a
`mac-secrets shell`, `MAC_SECRETS_SESSION` holds the loaded `project/env` (comma-separated
when several were loaded).
