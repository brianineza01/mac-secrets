# mac-secrets

A Go rewrite of [loteoo/ks](https://github.com/loteoo/ks), a macOS command-line
secrets manager, with:

- **Projects and environments** (`myapp` / `dev`, `staging`, `prod`) stored in SQLite,
  with a saved current context and `-p`/`-e` overrides.
- **Touch ID or password protects secrets.** Revealing, changing or removing
  existing values uses macOS LocalAuthentication, with optional timed read
  unlocks per environment. Listing names, hints and history never prompts.
- **3-character hints** (`sk-…`) so `ls` tells secrets apart without unlocking anything.
- **Timestamps and an audit log**: every secret has `created_at`, `updated_at` and
  `deleted_at`, and every add, update, remove and reveal is written to an
  append-only history. A reveal is fail-closed: if the audit write fails,
  no plaintext is returned.
- **Who and what, for every event**: the macOS user, `cli` or `web`, the
  command and flags, the program `run` started and its (redacted) arguments,
  the working directory, the calling process chain, the terminal or SSH
  client, and where the plaintext went. Refused prompts are logged as
  `auth.denied`. See `history -v` and `history --json`.

## Install

Requires macOS and Go 1.27+ (see `go.mod`) with cgo (the Xcode command-line tools).

```sh
make build             # -> bin/mac-secrets
make install           # go install ./cmd/mac-secrets
make install-man       # docs/mac-secrets.1 -> <GOBIN>/../share/man/man1
make install-skill     # link the agent skill into ~/.claude/skills and ~/.agents/skills
```

`man mac-secrets` then works whenever the install directory (`~/go/bin` by
default) is on `PATH`; otherwise run `man ./docs/mac-secrets.1`. Set
`MANDIR=...` or `SKILL_DIRS="..."` to install elsewhere.

[`docs/LOCAL_SETUP.md`](docs/LOCAL_SETUP.md) walks through the full setup:
requirements, three ways to put the binary on your `PATH` (`go install`, a
symlink to `bin/`, or versioned builds under `release/`), the Keychain prompt
after a rebuild, updating, uninstalling and troubleshooting.

### Using it from AI agents

[`skills/mac-secrets/SKILL.md`](skills/mac-secrets/SKILL.md) is an agent skill
(Claude Code, Codex and other tools that read `SKILL.md`) that teaches an agent
to discover secrets without prompting, hand them to programs with `run` instead
of reading them, store generated or piped values, warn you before a Touch ID
sheet, and stop when you cancel one. `make install-skill` links it for every
project; `make uninstall-skill` removes the links. See also
[Unlock policies](#unlock-policies-and-letting-an-ai-agent-read).

## Usage

```sh
mac-secrets add API_KEY                    # prompts for the value (hidden)
mac-secrets add API_KEY "$(pbpaste)"       # value as argument
pbpaste | mac-secrets add TOKEN            # value from stdin, byte for byte
mac-secrets add DB_PASS -g                 # generate 32 random alphanumerics
mac-secrets add SESSION_KEY -g -c hex -l 32   # like `openssl rand -hex 32`
mac-secrets update API_KEY                 # must already exist
mac-secrets set API_KEY newvalue           # add or update
mac-secrets show API_KEY                   # Touch ID / password, then prints
mac-secrets cp API_KEY                     # copy and clear after 45 seconds
mac-secrets ls                             # table on a terminal, names when piped
mac-secrets ls -a                          # include removed secrets
mac-secrets rm API_KEY                     # soft delete: value wiped, metadata kept
mac-secrets rename API_KEY SERVICE_KEY     # alias: mv
mac-secrets history                        # audit log for the current environment
mac-secrets history API_KEY --action reveal
mac-secrets history -v --action reveal,denied  # who, which command, from where
mac-secrets generate -l 24 -c ascii        # print a random value, store nothing
mac-secrets import .env                    # load a dotenv file; new keys do not prompt
mac-secrets export -f tfvars > secrets.auto.tfvars
```

`ls` on a terminal:

```
myapp/dev
NAME     HINT  CREATED              UPDATED              REMOVED
API_KEY  sk-…  2026-11-24 11:38:34  2026-11-24 11:38:34  -
PIN      -     2026-11-24 11:38:34  2026-11-24 11:38:34  2026-11-24 11:40:02
```

### Projects and environments

A fresh database starts with project `default` and environment `default`
selected, so the `ks`-style commands above work with no setup.

```sh
mac-secrets project add myapp -E dev -E staging -E prod
mac-secrets use myapp dev                  # or: use myapp/dev
mac-secrets add DATABASE_URL               # -> myapp/dev
mac-secrets -e prod add DATABASE_URL       # -> myapp/prod
mac-secrets -p myapp/staging ls
MAC_SECRETS_ENV=prod mac-secrets show DATABASE_URL

mac-secrets project ls
mac-secrets env ls [--all]
mac-secrets env add qa
mac-secrets env rm qa [--force]            # --force if it still holds secrets
mac-secrets project rm myapp [--force]
mac-secrets status                         # db path, context, key, Touch ID availability
```

The target environment is chosen in this order: `-p`/`-e` flags, then the
`MAC_SECRETS_PROJECT`/`MAC_SECRETS_ENV` environment variables, then the context
saved by `use`. If you give only a project, the current environment name is
used when that project has one with that name; otherwise the project's only
environment is used, and if it has several you get an error asking you to pick.

### Unlock policies (and letting an AI agent read)

Each environment starts in **always** mode: every read command asks for Touch
ID or your account password once. A timed policy (`timed` = 4 hours, or any
duration from 1 minute to 24 hours, e.g. `90m`) lets the first read ask to unlock the environment for reads; the command then
continues, and later commands read silently until the grant expires. The
environment automatically locks again at expiry. Grants persist across CLI
invocations and the web API.

For an environment an AI agent can read:

```sh
mac-secrets env add ai -p myapp
mac-secrets -p myapp -e ai env policy --unlock timed   # 4 hours; or --unlock 1h, 90m, ...
mac-secrets -p myapp -e ai run -- <agent cmd>
# or let the agent run:
mac-secrets -p myapp -e ai show API_KEY
```

Changing the policy shows an authentication sheet. The first read shows one
unlock sheet, then reads are silent until the policy duration has passed. Set the policy back
with `mac-secrets env policy --unlock always`. Without `--unlock`,
`mac-secrets env policy [env]` prints the current policy without prompting.

```sh
mac-secrets unlock              # authenticate now for the policy duration
mac-secrets unlock --for 30m    # a shorter grant, never longer than the policy
mac-secrets lock                # revoke the selected environment, no prompt
mac-secrets lock --all          # revoke every environment, no prompt
mac-secrets env ls              # policy and current unlock on a terminal
mac-secrets status              # selected environment's policy and unlock
mac-secrets history --action unlock,lock,policy
```

Explicit unlock always asks for authentication and replaces any earlier
grant. Changing a policy always prompts and revokes the environment's grants.
Writes that change or remove existing values always prompt, even while
unlocked. New values still follow the usual no-prompt behavior. `always`
environments cannot be manually unlocked.

**Security trade-off:** while an environment is unlocked, any process running
as your user can read it through mac-secrets. Keep sensitive environments in
`always` mode and use short grants for automation. Grants are HMAC-bound to a
subkey derived from the Keychain master key, including the database's key ID,
grant ID, environment identity and timestamps; database edits cannot create a
valid grant without the master key. A clock rollback to before the grant's
start invalidates it. Shortening a policy invalidates grants longer than the
current policy, and lock/revocation applies to future reads. Secrets already
injected into a process or shell remain there until that process exits or the
variables are removed; locking cannot retract plaintext already read.

### Copying secrets

`cp` marks the clipboard content as concealed and transient so compatible
clipboard managers skip it. A detached helper clears it after 45 seconds only
if the clipboard has not changed in the meantime. Use `--clear-after 2m` to
change the delay, or `--clear-after 0` to disable clearing. The
`MAC_SECRETS_CLIP_TIME` environment variable sets the default; the flag wins.

### Share a secret once

```sh
mac-secrets -p myapp/dev share API_KEY --note "For the deployment"
mac-secrets receive '<full-link>'
```

Each share starts its own server and Cloudflare quick tunnel. Install
`cloudflared` with `brew install cloudflared`. Quick tunnels work without a
Cloudflare account. Use `--tunnel none` for a link that works on the same Mac.

Send the link and generated password through different channels. The share
closes on delivery, after 15 minutes by default, after five wrong passwords,
or when you press Ctrl-C. The sending Mac must stay online and awake while the
share is open. `caffeinate` prevents idle sleep during that time.

The decryption key is in the URL fragment, so the browser leaves it out of
requests and Cloudflare sees only ciphertext. Cloudflare serves the browser
page and could in principle alter its code to read the key and plaintext.
`mac-secrets receive <link>` runs the decryption code locally and avoids
that risk. Use `receive --save` to add the secret to the selected environment
without printing its value.

The web UI does both too: **Share** on a secret (expiry, password, wrong
passwords allowed, note), and **Receive a link** in the Shares view, which
fetches and decrypts on your Mac like `receive` and saves into the current
environment.

### Syncing between Macs

`sync` keeps one vault in step across Macs through a Cloudflare R2 bucket (or
any S3-compatible storage). There are no accounts: one Mac sets it up and
prints a connection code, and the other joins with it.

```sh
# First Mac. Create an R2 bucket and an API token with Object Read & Write on it.
mac-secrets sync setup --account <cloudflare account id> --bucket mac-secrets-sync \
    --access-key-id <token access key id>      # asks for the secret access key
mac-secrets key export                          # Touch ID; prints the master key

# Second Mac: paste the connection code, then the master key.
mac-secrets sync join
mac-secrets sync status
```

Keep both codes in a shared group in Passwords. **The connection code** holds
the bucket, the storage token and a random sync key, which opens every name,
hint, history entry and policy in the bucket. **The master key** opens values;
sync never uploads it. Joining without it (press Enter at the prompt) syncs
everything else, and values become readable after `mac-secrets key import`.
Secrets the joining Mac already had are re-encrypted with the shared master
key and uploaded, so the key is required then.

Each Mac writes only to its own folder in the bucket: encrypted, numbered
records, each holding the latest state of what changed and chained to the
previous one by hash, so a missing, reordered or edited record stops sync
instead of being applied. Records are padded to 4 KiB, and object names are
random. A command uploads what it changed when it finishes. Read commands
first apply the other Mac's changes, waiting at most 2 seconds, and a launchd
agent (`sync agent install`, done by setup and join) syncs every minute.
Commands work offline; uploads wait. Unlocks, the saved context, AWS SSO
sessions/bindings/STS caches and the clipboard delay stay per Mac. Unlock
policies sync, and a policy synced from
the other Mac revokes this Mac's unlocks for that environment, as a local
change does.

When both Macs change the same secret before syncing, the later change (by a
clock that can't run backwards past what it has seen) wins on both, and the
other value is kept encrypted for 30 days. A removed environment or project
wins over secrets added to it at the same time, and those are kept the same
way. `sync conflicts` lists kept values with their hints;
`sync resolve <id> --keep other` restores one (Touch ID), and
`--keep current` dismisses it.

```sh
mac-secrets sync now                    # upload and download immediately
mac-secrets sync conflicts
mac-secrets sync resolve 3 --keep other
mac-secrets history -v                  # synced events show which Mac they came from
mac-secrets sync code                   # print the connection code again (Touch ID)
mac-secrets sync rotate --new-credentials   # after losing a Mac, with a new R2 token
mac-secrets sync leave                  # stop syncing here; the local vault stays
```

Trade-offs:

- **The storage provider sees sizes and timing.** It sees how many objects
  each Mac writes, their size rounded up to 4 KiB, when, and from which IP
  address. It does not see names, hints, values, history or policies.
- **One token and one sync key for both Macs.** Neither can be revoked for one
  Mac alone. After losing a Mac, replace the R2 token, run
  `sync rotate --new-credentials`, join again with the new code on the other
  Mac, and change any values the lost Mac could read. Rotation does not change
  the master key.
- **Synced changes apply without Touch ID.** An update or removal made on the
  other Mac applies here without a prompt. The value it replaced is kept as a
  conflict only when the two edits were concurrent; a change made on top of
  this Mac's value simply replaces it, as a local update would.
- **Up to a minute behind.** There is no push notification; the agent polls.
  An idle check costs one listing and one conditional read per other Mac,
  well inside R2's free tier.

### AWS IAM Identity Center (SSO) auto-refresh

Bind any `mac-secrets` environment to an AWS IAM Identity Center session, account
and role so `mac-secrets run` automatically vends and refreshes short-lived STS
credentials — with **zero** `~/.aws/config`, `~/.aws/credentials`, or
`~/.aws/sso/cache` files on disk.

#### 1. Log in once per Mac

```sh
mac-secrets aws-sso login work \
  --start-url https://identitycenter.amazonaws.com/ssoins-... \
  --region us-east-1
```

This runs the official AWS OIDC device authorization flow (`sso:account:access`
with refresh tokens), opens your browser once for MFA/approval, and stores the
encrypted OIDC client and rotating OAuth refresh token in a strictly device-local
SQLite table (never synced to R2, so two Macs never collide on rotating tokens).

#### 2. Bind an environment to an account & role

```sh
mac-secrets -p hc-infra -e dev-readonly aws-sso bind \
  --session work \
  --account 860574615520 \
  --role DevEcrAppAccess \
  --region eu-north-1
```

If that environment already has old static `AWS_*` keys stored in it, `bind`
prints their names and the exact `rm` command to clean them up. Even before you
remove them, `mac-secrets run` strips stale stored and ambient AWS vars
(`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`,
`AWS_SECURITY_TOKEN`, `AWS_CREDENTIAL_EXPIRATION`, `AWS_DEFAULT_REGION`,
`AWS_PROFILE`, `AWS_CONFIG_FILE`, `AWS_SHARED_CREDENTIALS_FILE`) before `--tf` /
`--prefix` expansion and injects only the fresh STS credentials plus
`AWS_REGION` and `AWS_SDK_LOAD_CONFIG=0`.

#### 3. Set unlock policies by risk tier & run

```sh
# Read-only / agent-friendly env: unlock once per workday, silent parallel runs
mac-secrets -p hc-infra/dev-readonly env policy --unlock 8h

# Prod / write env: keep default Touch ID on every run
mac-secrets -p hc-infra/prod-admin env policy --unlock always

# Run Terraform, AWS CLI, or scripts normally (parallel runs share one locked refresh)
mac-secrets -p hc-infra/dev-readonly run -- terraform plan
mac-secrets -p hc-infra/dev-readonly run -- aws sts get-caller-identity

# Inspect sessions, bindings, and STS cache expiry (never prompts)
mac-secrets aws-sso status --all
mac-secrets -p hc-infra/dev-readonly aws-sso unbind
```

When an OAuth refresh token eventually expires (e.g. after your org's max session
lifetime), `run` fails and tells you to run `mac-secrets aws-sso login <session>`,
which reuses the saved start URL and region. You don't need to bind again. On a
second synced Mac, run `aws-sso login` and `aws-sso bind` locally on that Mac.
- **Rebuilt binaries.** The agent can't answer Keychain dialogs, so it
  disables them. After you rebuild mac-secrets it logs an error until you run
  any command in a terminal and allow Keychain access.
- **No compaction yet.** Records are never merged, so a Mac joining later
  downloads every record ever written. That is fine for years of normal use
  but grows without bound.
- **Hints stay plaintext locally**, as before; only the bucket copy is encrypted.

### Web UI

```sh
mac-secrets ui                              # opens your browser
mac-secrets -p myapp/dev ui --no-open        # print the login link instead
mac-secrets ui --port 8080 --idle-timeout 30m
```

The UI is embedded in the same binary: no Node, npm, CDN or separate server
is needed to run it. A bar at the top shows where you are as
`project / environment`; each part opens a searchable switcher, and switching
keeps you on the same page. Choosing a project that has the environment you are
in switches straight to it; otherwise it asks which environment to open. The
sidebar holds the pages: **Secrets** (add, generate, replace, rename, reveal,
copy, multi-select removal), **Import & export** (with a dry-run plan you review
before applying), **Activity** (history), a **Generator** and **Vault** (status,
clipboard delay, project and environment management).

The address names the context, as in `#/myapp/prod/secrets`, so a reload, a
bookmark or a new tab opens the same place. The UI never picks a project or
environment for you and ignores the CLI's saved context (`mac-secrets use`):
pages that work on one environment ask you to choose it, and every API request
must name both. Global `-p` and `-e` flags and their environment variables only
choose where the first page opens. New projects need at least one environment.
Shell sessions and process injection still run in your terminal with `shell`,
`inject` or `run`.

Each environment's unlock policy and lock state sit above its secrets, with a
live countdown while it is unlocked. **Lock now**, **Unlock for…** and **Change
policy** manage it there, and the top bar offers **Lock all**. Unlocks and
policy changes show the Touch ID sheet; locking never does.

The server binds **127.0.0.1 only**, on a random port unless `--port` is given.
The terminal prints a login URL containing a random 256-bit token. Opening it
exchanges the token once for an HttpOnly, SameSite=Strict session cookie,
then redirects to `/` to remove the token from the address bar. Treat that
initial link as a credential. If it was already used and the browser lost its
cookie, restart the command for a fresh link. Cookies have Path=/ and omit
Secure because the connection uses HTTP on loopback.

Every route except login requires the cookie. Exact loopback Host checks
protect against DNS rebinding. Changes and reveals require JSON, the page's
exact Origin and a per-session CSRF token; the server enables no CORS access.
A strict Content Security Policy allows only embedded scripts and styles,
blocks framing, and disables base URLs; the component library adds its own
CSS as constructed style sheets, so no `'unsafe-inline'` is needed. Responses use no-store caching,
no-referrer, nosniff and X-Frame-Options: DENY. Request bodies are limited to
1 MiB (5 MiB for imports), and HTTP timeouts are set. Vault operations run one
at a time so authentication sheets never overlap.

**Touch ID / password sheets appear on the Mac running mac-secrets.** The UI
uses the same vault authentication rules as the CLI: reveal, copy, export and
changes or removal of existing values follow the CLI policies. Reads prompt
once unless a timed unlock is still valid; existing-value writes always prompt.
New values, metadata, history and dry runs do not prompt. Canceling a sheet changes nothing and
shows `authentication canceled`. UI reveals are recorded as `ui-show`,
`ui-copy` or `ui-export`. Values are returned only by POST requests, never in
GET URLs, and are not logged by the web server.

Revealed values and exports open in a window that hides after 30 seconds
(a bar shows the time left), when you navigate or hide the tab, or when you
close it (**Hide now**). **Copy on Mac** uses the concealed
clipboard and the CLI's detached auto-clear helper (45 seconds by default;
`MAC_SECRETS_CLIP_TIME` changes the default, and the page accepts a delay or
`0` to disable clearing). It clears only if the clipboard has not changed.
The separate **Browser copy** option uses `navigator.clipboard` and is
**not auto-cleared or marked concealed**; the page warns when you use it.
Downloaded exports are plaintext files created in the browser, so treat them
like `.env` files. Import expansion uses earlier input keys, then the server
process's environment, just as the CLI does.

Stop with Ctrl-C or SIGTERM. The default idle timeout is 15 minutes without
requests; `--idle-timeout 0` disables it. An open tab checks every two seconds
that the server is still up, but those checks don't keep the server alive. When
the server stops or the session is gone, the tab clears the page and closes
itself. If the browser won't let it close (after you typed a new address in that
tab, say), it shows that the session ended. A tab left untouched (no pointer, keyboard,
scroll or touch input) for `--tab-timeout` (default 2 minutes, `0` disables)
warns that it is about to close, then clears its contents and closes 30 seconds
later; any input in that time keeps it open. An active operation, including an authentication
sheet, prevents idle shutdown until the request finishes.

For an isolated manual trial, build the binary, then run:

```sh
MAC_SECRETS_DB="$(mktemp -d)/secrets.db" \
MAC_SECRETS_KEYCHAIN_SERVICE=mac-secrets-webui \
  ./bin/mac-secrets ui --no-open --idle-timeout 15m
```

Open the printed link, create a project/environment, and add a new key (no
Touch ID prompt). Reveal, copy, export, update, rename and remove it to try
the corresponding Mac authentication sheets. Cancel an update and confirm
the original value and history remain unchanged. Try an import preview (no
prompt), then an overwrite (one prompt), and verify reveal hiding and the
two clipboard options. Stop the server and delete the trial Keychain item
with `security delete-generic-password -s mac-secrets-webui` when finished.
Automated web tests use fake authentication, an in-memory Keychain and fake
clipboard helpers; real browser rendering, Touch ID sheets and NSPasteboard
behavior have not been manually verified for the UI.

### Sessions

Open a new shell containing the selected environment's secrets:

```sh
mac-secrets -p myapp -e dev shell
pnpm dev
exit
```

Alternatively, enable the shell hook in `~/.zshrc` or `~/.bashrc`:

```sh
eval "$(mac-secrets hook zsh)"   # zsh
# or: eval "$(mac-secrets hook bash)"   # bash
```

After restarting the shell or evaluating the appropriate line, load secrets
into the current shell, optionally including Terraform variables, and remove
those variables when finished:

```sh
mac-secrets inject --tf
terraform plan
mac-secrets eject
```

Both session commands accept `-k KEY`, `--prefix` and `--lowercase`; use
`-p` and `-e` to select a project and environment. Those flags may come
before `inject` or `eject` (`mac-secrets -p myapp -e dev inject`). `inject`
saves each name's previous value and `eject` restores it, or unsets the name
if it was unset. Re-injecting restores names that dropped out of the set and
keeps the original saved value for names that stay. Names on a deny-list are
skipped with a warning and left untouched: `PATH`, `HOME`, `SHELL`, `USER`,
`LOGNAME`, `TMPDIR`, `PWD`, `OLDPWD`, `IFS`, `PS1`, `PS2`, `PS3`, `PS4`,
`PROMPT`, `PROMPT_COMMAND`, `RPROMPT`, `ENV`, `BASH_ENV`, `ZDOTDIR`,
`CDPATH`, `FPATH`, `TERM`, and any name starting with `LD_`, `DYLD_`,
`MAC_SECRETS_` or `_MAC_SECRETS_`. `eject` does not affect a `shell`
session; exit that shell to unload it. A nested `shell` also inherits the
outer session's variables. Fish is not yet supported for in-place injection.

`MAC_SECRETS_SESSION` contains the active `project/env` and can be shown in
your prompt, for example with zsh `RPROMPT='${MAC_SECRETS_SESSION}'` or a
Starship `env_var` module.

Shell variables are inherited by every process started from the shell and can
be read by same-user processes (for example, with `ps eww`). mac-secrets never
writes session variables to disk; closing the terminal ends the session.

### Using secrets in programs

`export` and `run` decrypt every secret in the environment (or the keys you
name) after a single prompt. `import` loads a file into the environment.

```sh
mac-secrets -e prod export > .env.prod     # dotenv (default)
eval "$(mac-secrets export -f shell)"      # export KEY='value' lines
mac-secrets export -f json API_KEY DB_URL
mac-secrets export -f tfvars > secrets.auto.tfvars
mac-secrets export -f tfvars-json > secrets.auto.tfvars.json
mac-secrets export --prefix TF_VAR_ --lowercase
mac-secrets -p myapp -e prod run -- ./deploy.sh
mac-secrets run -k DATABASE_URL -- psql
mac-secrets run --prefix TF_VAR_ --lowercase -- terraform apply
```

`--tf` also adds a `TF_VAR_` copy using the lowercase original secret name.
`--prefix` is prepended to each output name. `--lowercase` lowercases the
secret's own name first, so `DB_PASSWORD` becomes `TF_VAR_db_password`. A
result that is not valid for the format is skipped with a warning. Shell
names must match `^[A-Za-z_][A-Za-z0-9_]*$`. `run` passes any name when
`--prefix` and `--lowercase` are not set; with either flag, `run` uses that
same shell-name rule. Terraform names match `^[A-Za-z_][A-Za-z0-9_-]*$`, and
dotenv names the same rule as secret keys. `tfvars-json` is JSON restricted
to Terraform names. Two secrets that map to the same name are an error.
`run` replaces any inherited variable of the mapped name. `--tf` is for
environment variables; `export --tf -f tfvars` and `-f tfvars-json` are
errors.

#### Several environments at once

Repeat `-e`, or give it a comma-separated list, to layer environments
instead of nesting one `mac-secrets run` inside another. Each entry is an
environment of the selected project or `project/env`; `MAC_SECRETS_ENV`
takes the same comma-separated list.

```sh
mac-secrets -p myapp -e shared -e dev run -- ./server
mac-secrets -p myapp -e dev,infra/shared export > .env
mac-secrets -p myapp -e shared,dev inject
```

`run`, `export`, `shell` and `inject` read the environments in order, and a
key in a later environment overrides the same key in an earlier one. The
overridden names, never the values, are printed to stderr, for example
`myapp/dev overrides API_URL`. The whole set needs **one** Touch ID /
password sheet, such as "inject 14 secrets from myapp/shared, myapp/dev".
Environments that are already unlocked add nothing to it, and the sheet
unlocks every timed environment it covers. `-k` keys must exist in at least
one environment. `unlock` (one sheet), `lock` and `status` act on every
listed environment. Every other command takes one environment and rejects a
list. Name mapping and collision checks apply to the merged set, and
`MAC_SECRETS_SESSION` lists every loaded environment, comma-separated.

#### Dotenv

`export` writes dotenv that mac-secrets reads back exactly: parsing the
formatted file returns the same keys and values, including quotes, `$` and
`${}`, backticks, backslashes, `#`, spaces, tabs, carriage returns, line
breaks, unicode and empty strings. A value with no single quote and no
carriage return or line break is single-quoted, which is literal in Node
dotenv, python-dotenv, godotenv and Docker Compose, and inert if a shell
sources the file. Anything else is double-quoted with `\\ \" \n \r \$` and
backticks escaped, so a sourcing shell never expands or executes it. Other
parsers may differ on that double-quoted fallback; use `-f json` or `-f shell`
when a different tool must round-trip those values. `\n` and `\r` in that
fallback are dotenv escapes, not shell escapes.

`import` accepts the same modern syntax:

- a UTF-8 BOM, CRLF line endings, blank lines and full-line `#` comments
- an optional `export ` prefix
- `KEY=value` and `KEY: value`, with whitespace around `=`
- unquoted values, trimmed, with an inline comment only when a space or tab precedes `#`
- single-quoted and backtick-quoted values, taken literally, which may span lines
- double-quoted values, which may span lines, with `\n \r \t \" \\ \$` and a backslash-backtick; any other escape is kept as written
- a comment after the closing quote, and empty values

The last copy of a duplicated key wins; earlier copies are warnings.
`--expand` turns on `${VAR}`, `$VAR` and `${VAR:-default}` in unquoted and
double-quoted values. An earlier key in the file is used before the process
environment. A reference with no default that is still undefined is an error.
Single quotes, backticks and an escaped `\$` are not expanded. A default is
taken literally, and an empty value counts as defined, so `${VAR:-default}`
does not replace it. Expansion is off unless you pass `--expand`.

#### Import

```sh
mac-secrets import [file] [--format auto|dotenv|tfvars|tfvars-json|json]
```

The file defaults to stdin (`-` is stdin too). `--format auto` reads `.tfvars`
as Terraform, `.json` and `.tfvars.json` as JSON, and everything else,
including stdin, as dotenv.

| Flag | |
|---|---|
| `--overwrite` | replace existing keys |
| `--skip-existing` | leave existing keys unchanged |
| `--expand` | expand dotenv references (dotenv only) |
| `--skip-invalid` | skip non-string tfvars values and invalid key names, with warnings |
| `--dry-run` | print what would change and write nothing; no prompt |
| `--prefix` / `--strip-prefix` | rename keys on the way in (`--strip-prefix` runs first) |
| `--no-hint` | don't store a plaintext hint |

Everything is validated before any write. Without `--overwrite` or
`--skip-existing`, one existing key aborts the import and nothing is stored;
the error lists the conflicts. Invalid key names do the same unless
`--skip-invalid`. Blocks in a `.tfvars` file are always an error. The writes
then happen in one database transaction, each with its own audit event.

Importing only new keys does not prompt. Overwriting prompts once, before the
write (`overwrite 3 secrets in myapp/dev`). A refused prompt writes nothing.
Stderr then reports `Imported N new, updated M, skipped K into project/env`.

#### Terraform

A generated tfvars file contains plaintext. Put it in `.gitignore` and treat
it like a `.env`.

```sh
mac-secrets export -f tfvars > secrets.auto.tfvars
mac-secrets run --prefix TF_VAR_ --lowercase -- terraform apply
mac-secrets import secrets.auto.tfvars
mac-secrets import --strip-prefix TF_VAR_ terraform.tfvars
```

`export -f tfvars` writes `name = "value"` with HCL escaping (`${` becomes
`$${`, `%{` becomes `%%{`). String literals and heredocs (`<<EOT`, `<<-EOT`)
import. Numbers, bools, lists, maps, interpolations and function calls do
not, unless `--skip-invalid` is set. Keys that are not Terraform names are
omitted from `-f tfvars` and `-f tfvars-json` with a warning. Terraform
strings are Unicode text; writing them normalizes to composed form (NFC), so
a value that was only a different encoding of the same characters may not
come back byte for byte.

### Configuration

| Variable | Default | |
|---|---|---|
| `MAC_SECRETS_DB` (or `--db`) | `~/Library/Application Support/mac-secrets/secrets.db` | database file |
| `MAC_SECRETS_PROJECT` / `MAC_SECRETS_ENV` | saved context | per-shell override |
| `MAC_SECRETS_KEYCHAIN_SERVICE` | `mac-secrets` | Keychain service name of the master key |
| `MAC_SECRETS_CLIP_TIME` | `45s` | clipboard clear delay; `0` disables |

Shell completion (including secret, project and environment names, which
never prompt):

```sh
mac-secrets completion zsh > "${fpath[1]}/_mac-secrets"
```

### Coming from ks

| ks | mac-secrets |
|---|---|
| `ks init` | `mac-secrets init` (optional; done on first use) |
| `ks add / update / show / cp / rm / ls` | same names (`get`, `copy`, `remove`, `list` are aliases) |
| `ks -k ProjectA …` / `KS_KEYCHAIN` | `-p ProjectA` (+ `-e env`) / `MAC_SECRETS_PROJECT` |
| `openssl rand -hex 32 \| ks add k` | `mac-secrets add k -g -c hex -l 32` (the pipe works too) |

Key names follow the same rule as ks: letters, digits, dots, dashes and
underscores. Values are read byte for byte from stdin, and `show` adds a
trailing newline only when writing to a terminal.

To migrate a ks keychain (this unlocks it once per key, through ks):

```sh
for k in $(ks ls); do ks show "$k" | mac-secrets add "$k"; done
```

## Design

```
cmd/mac-secrets      entry point
internal/cli         cobra commands; all I/O, clipboard, exec, auth and Keychain injected
internal/web         loopback HTTP API, session/CSRF checks; embeds the built UI (dist/)
ui                   React + Vite + ui-sdk source for the web UI (make ui rebuilds dist/)
internal/dotenv      dotenv parser and the canonical export format
internal/tfvars      Terraform .tfvars and .tfvars.json
internal/vault       master key lifecycle, context resolution, add/update/reveal
internal/store       SQLite schema, migrations, projects/envs/secrets/events
internal/crypto      AES-256-GCM, hints, random generation
internal/clipboard   concealed clipboard writes and conditional clearing
internal/auth        LocalAuthentication (cgo), plus a fake for tests
internal/keychain    Security framework generic-password items (cgo), plus an in-memory fake
```

### Storage: encrypted SQLite plus one master key in the Keychain

I considered two designs:

1. **One Keychain item per secret**, with SQLite holding only metadata.
2. **Ciphertext in SQLite, one master key in the Keychain.** ← chosen

I chose option 2 because it keeps all of a project's data in a single file
with transactional consistency between values, metadata and history.
`export` and `run` can decrypt a whole environment after one prompt (or use a
valid timed grant), and the Keychain holds just one item per
database instead of hundreds.

- Each database has a random 256-bit master key. It's stored as a
  generic-password item in your **login Keychain** (service `mac-secrets`,
  account `master-key-<random id>`, which is recorded in the database). An
  encrypted check value in the database detects a mismatched key.
- Values are sealed with **AES-256-GCM** using a random nonce per write. The
  additional authenticated data is the environment id and key name, so a
  ciphertext copied into another row fails to decrypt.
- The database file is created with mode `0600` in a `0700` directory.
  Removed values are wiped and `PRAGMA secure_delete` zeroes freed pages.

### Authentication

Every reveal in an `always` environment, every new timed unlock, and every
change or removal of an existing secret calls `LAContext evaluatePolicy:` with
**`LAPolicyDeviceOwnerAuthentication`**. That shows the system sheet ("mac-secrets
is trying to reveal secret "API_KEY" from myapp/dev"), which accepts Touch ID
with a fallback to your account password. Only after it succeeds does
mac-secrets carry out the protected operation. `update`, `set` of an existing
key, `rm`, `rename` (or `mv`), and removal of a project or environment that
contains secrets each prompt once per command. Adding a new key, `set` of a
new key, and removal of an empty project or environment do not prompt. Reads
covered by a valid timed grant do not call LocalAuthentication. Policy changes
always prompt and revoke existing grants.

**Why not a Keychain item with `SecAccessControl` user presence?** That would
make the Keychain itself refuse to release the key without Touch ID. However,
access-control items only exist in the data-protection Keychain, which requires
a `keychain-access-groups` entitlement. That entitlement requires an Apple
Developer signing identity and provisioning profile, and a plain `go build`
binary gets `errSecMissingEntitlement` (-34018). If this binary is ever
distributed signed, moving the master key into such an item is the natural
upgrade, and `internal/keychain` is the only package that would change.

### Security trade-offs, stated plainly

- **The Touch ID gate is enforced by mac-secrets, not by cryptography.** The
  master key sits in the login Keychain, which is unlocked while you're logged
  in. That item's access list trusts the binary that created it: any *other*
  program, including `security find-generic-password -w`, triggers a macOS
  "allow access" dialog. So the protection against other code running as you
  is that Keychain dialog, not Touch ID. During a timed unlock, other processes
  can ask mac-secrets itself to read that environment without a sheet. After you rebuild mac-secrets its code
  hash changes, and macOS asks once whether the new binary may read the key.
- **Hints leak data.** The first 3 characters of each value are stored in
  plaintext so `ls` can show them. Values shorter than 8 characters get no
  hint, generated values (`-g`, or Generate in the web UI) never get one, and
  `--no-hint` disables it per secret. Many secrets share well-known
  prefixes (`sk-`, `ghp_`, `AKIA`), so a hint usually reveals the kind of
  credential and very little entropy. For short or human-chosen secrets, use
  `--no-hint`.
- **Metadata is plaintext.** Project, environment and key names, timestamps and
  history are readable by anyone who can read the database file. Ciphertext
  length reveals the value length. The `meta` table stores the key id, the
  key check and the saved context in the clear. Soft-deleted rows keep their
  names and timestamps. Files you export or import are plaintext.
- **The audit log is append-only, not tamper-proof.** SQLite triggers reject
  `UPDATE` and `DELETE` on `events` and `invocations`, but anyone who can write
  the file can drop the triggers.
- **Activity context is plaintext too.** It includes working directories,
  process paths and the command lines of programs `run` starts. Those are
  redacted of URL passwords, credential headers and `--password=x` /
  `DB_PASSWORD=x`-style pairs, but redaction is pattern-based: a credential
  typed as a bare argument can still be recorded. LocalAuthentication does not
  report whether Touch ID or the password was used, so events record that the
  owner prompt was satisfied, not which method.
- **Values you pass as arguments** (`add KEY value`) end up in shell history and
  are briefly visible in `ps`. Prefer the hidden prompt or stdin. Secrets
  injected by `run` are visible to that process and its children.

### Data model

- `projects(id, name, created_at)`
- `environments(id, project_id, name, created_at)`
- `secrets(id, environment_id, name, ciphertext, hint, created_at, updated_at, deleted_at)`.
  A unique index covers active names only, so re-adding a removed key creates a
  new row and the old row stays as a record. Removing an environment or project
  hard-deletes its secret rows, including soft-deleted ones. The audit events
  remain.
- `events(id, at, action, project, environment, secret, detail, invocation_id, auth)`. Names are
  denormalised so history survives removal of a project or environment.
  Actions: `project.create/remove`, `env.create/remove/policy/unlock/lock`,
  `secret.add/update/remove/rename/reveal` and `auth.denied`. `auth` is
  `prompt`, `unlock` (a timed unlock covered it), `denied` or empty. The detail column records whether a
  reveal was a `show`, `copy`, `export`, `run`, `shell`, `inject`, `ui-show`,
  `ui-copy` or `ui-export`. The reveal audit is fail-closed: the value is
  returned only after those rows are written.
- `invocations` is one append-only row per CLI process or web request that
  wrote events: channel, user, uid, host, command, flags, exec path and
  redacted argv, input, output, cwd, pid, ppid, parent processes, tty, SSH
  client, binary and version, and for the web UI the endpoint, User-Agent and
  a random per-login session id. It never holds secret values.
- `unlocks` holds per-environment grant IDs, grant/expiry/revocation timestamps,
  request reasons and HMACs. `environments.unlock_ttl_seconds` is the current
  read policy (0 means always authenticate).
- `meta(key, value)` holds the master key id, the key check value, the
  saved context, this database's random sync device id and, with sync on, the
  bucket settings (the sync key and storage secret are in the Keychain).
- Sync adds `sync_state` (the version of each synced project, environment and
  secret, kept up to date by triggers), `sync_outbox_events`, `sync_outgoing`
  (sealed records not yet uploaded), `sync_peers` (how far each other Mac's log
  has been applied) and `sync_conflicts`. `events.origin` marks events received
  from another Mac.

Migrations are numbered and tracked with `PRAGMA user_version`.

## Verification status

### Prompt-free end-to-end suite (`make e2e`)

`make e2e` runs the real mac-secrets binary against the real platform, with no
Touch ID, password or Keychain dialog and nothing for you to click. It takes
under two minutes (two cases wait out a one-minute unlock grant) and needs a
logged-in GUI session with an unlocked login Keychain.

```sh
make e2e                 # builds a temporary e2e binary, runs ./e2e/, cleans up
make e2e-bin             # just builds bin/mac-secrets-e2e (never used by build/install)
```

The suite builds the binary with the `e2e_auth` tag. In that binary only:

- a fake authenticator answers every authentication request instantly
  (`MAC_SECRETS_E2E_AUTH=approve|deny`) and appends one JSON line per request
  to `MAC_SECRETS_E2E_AUTH_LOG`, so tests count prompts and check their
  reasons exactly. It does not exist in `make build` or `make install`
  binaries, which always use LocalAuthentication.
- the binary refuses to run unless `MAC_SECRETS_DB` and
  `MAC_SECRETS_KEYCHAIN_SERVICE` point away from your real vault (the default
  database path and the `mac-secrets` service are rejected), so it cannot read
  or modify real data.
- Keychain user interaction is switched off, so anything that would have shown
  a Keychain dialog fails instead.

Every test uses a fresh temporary database, its own auth log and a unique
`mac-secrets-e2e-<random>` Keychain service, deleted at the end (the suite
fails if any `mac-secrets-e2e-` item remains). Your clipboard is saved before
and restored after. What is real: the SQLite file, the login Keychain, the
macOS pasteboard, zsh and bash, Terraform, the HTTP server and headless Chrome.
What is faked: only the Touch ID/password sheet. It covers:

- ks parity: byte-exact `add`/`show`/`ls`/`cp`/`update`/`rm`, exact error texts;
- the prompt matrix: which commands prompt (once, with which reason) and which
  never do, plus the audit trail (one `secret.reveal` event per revealed secret);
- Cancel/deny paths: every protected command exits non-zero with
  "Authentication canceled", prints no value, and leaves the clipboard, data,
  history, policies and grants unchanged;
- unlock policies: `timed` (4h), silent reads while unlocked, `lock`,
  `lock --all`, bounds on `unlock --for`, expiry after the policy, writes still
  prompting, and database tampering (extended expiry, a grant copied to another
  environment, a changed policy) not producing or lengthening a grant;
- the real pasteboard: value, concealed and transient markers, clearing after
  the delay, a newer copy left alone, `--clear-after 0`, `MAC_SECRETS_CLIP_TIME`,
  and no secret in the helper's arguments;
- `shell`, and `inject`/`eject` through the hook, in zsh and bash;
- dotenv, JSON and tfvars round trips, and exported files that run no code when
  sourced;
- `run --tf` with Terraform (skipped if `terraform` is missing);
- the web UI over HTTP (login, Host/Origin/CSRF checks, headers, CRUD, reveal,
  copy, export, policy, unlock, lock, deny, idle shutdown) and screenshots in
  headless Chrome (skipped if Chrome is missing), written to
  `$TMPDIR/mac-secrets-e2e-artifacts/<timestamp>/` and printed at the end;
- eight concurrent first runs on a new database creating one Keychain item.

The tamper cases are skipped if `sqlite3` is not installed.

Automated tests (`go test ./...`) cover command behaviour, encryption, the
SQLite store, dotenv and tfvars import/export, and the zsh and bash hooks.
They include concurrent first opens of a new database, fail-closed reveal
auditing, inject/eject restore of pre-existing variables, and clipboard
clearing when the clear helper cannot be started. The tests stand in for
Touch ID and the Keychain and use a temporary database. Unlock-policy tests
use an injected clock and cover expiry, rollback, forged grants, migration
from a v1 database, concurrent reads, mutation authentication, cancellation,
atomic audit writes, CLI commands and the web API security middleware.

End-to-end run on this Mac (2026-11-24, commit `fac3f16`, real binary, real
Touch ID sheets approved by the owner, temp database and throwaway Keychain
service):

- Adds, imports of new keys, `ls`, `history`, `status` never prompted; every
  reveal and change (`show`, `export`, `run`, `update`, `set`, `import
  --overwrite`, `rename`, multi-key `rm`, `project rm --force`, `cp`, `shell`,
  `inject`) showed exactly one sheet and behaved as documented.
- NSPasteboard: copies carry the concealed and transient markers, clear after
  the delay, a newer copy is not cleared, and `--clear-after 0` keeps the value.
- `shell` sessions and `inject`/`eject` in zsh and bash (non-interactive
  shells): values loaded, previous variables restored, `PATH` refused.
- `run --tf -- terraform plan` (Terraform 1.17) received `TF_VAR_api_key`.
- Export/import round trips (dotenv, tfvars) matched byte for byte.
- Web UI over HTTP against the real server: single-use login, Host and Origin
  rejection, security headers, reveal/copy/update/rename/remove each with one
  sheet, `ui-*` audit events, idle shutdown.
- No secret value was found on disk afterwards.

Not yet verified by hand (they need the owner at the keyboard; `make e2e`
replaces the sheet with a fake, so it cannot show these):
- the real Touch ID / password sheet: that it renders for this binary, with the
  right text, for timed unlocks and policy changes too;
- the "Use Password..." fallback in that sheet;
- the Keychain access prompt after a rebuild (and for `security -w`);
- closing the terminal while a clipboard clear is pending, and clipboard-manager
  history;
- fully interactive shell use, and interactive use of the web UI in a browser.
Pressing Cancel is no longer on this list: the deny paths of the CLI and the
web API are covered by `make e2e` (the sheet's own Cancel button maps to the same
error, which is the part still checked by hand).
The manual checklist is section 6 of `docs/ANALYSIS.md`.

## Development

```sh
make test     # go vet + go test ./...
MAC_SECRETS_KEYCHAIN_TEST=1 go test ./internal/keychain/   # also exercise the real login Keychain
make ui       # npm ci + build ui/ into internal/web/dist (Node 20.19+ or 22.12+)
```

The web UI source lives in `ui/` (React 19, Vite, [ui-sdk](https://ui-sdk.dev)).
Its build output in `internal/web/dist` is committed, so `make build` and
`go install` work without Node. After changing anything in `ui/`, run
`make ui` and commit the rebuilt `dist/` with the source. The page runs under
the server's strict CSP, so it must not use inline scripts or `<style>` tags.

Tests never prompt: the CLI and vault tests use `auth.Fake` and
`keychain.Memory`, and point `MAC_SECRETS_DB` at a temp directory.
