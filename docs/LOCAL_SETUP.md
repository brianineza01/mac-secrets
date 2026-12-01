# Building and installing mac-secrets locally

This guide builds `mac-secrets` from a checkout and puts it on your `PATH`, with
its man page, shell completion and agent skill. The short version:

```sh
git clone https://github.com/brianineza01/mac-secrets.git
cd mac-secrets
make build                                   # -> bin/mac-secrets
ln -sfn "$PWD/bin/mac-secrets" ~/.local/bin/mac-secrets
mac-secrets status
```

## Requirements

### To build and run

| Requirement | Why | Check |
|---|---|---|
| **macOS** (Apple silicon or Intel) | The vault uses the login Keychain, LocalAuthentication and AppKit. There is no Linux or Windows build. | `sw_vers` |
| **Go 1.27.4 or later** | The version in `go.mod`. With an older Go, `GOTOOLCHAIN=auto` (the default) downloads the right one. | `go version` |
| **cgo and the Xcode Command Line Tools** | Keychain, Touch ID and clipboard access are Objective-C called through cgo, linking the `Security`, `CoreFoundation`, `Foundation`, `LocalAuthentication` and `AppKit` frameworks. | `xcode-select -p`, `go env CGO_ENABLED` (must be `1`) |
| **make** | Runs the build targets. It comes with the Command Line Tools. | `make --version` |
| **git** | Clones the repo and stamps the version (`git describe`) into the binary. Without git the version reads `dev`. | `git --version` |

Install the Command Line Tools with `xcode-select --install` if `xcode-select -p`
fails. A full Xcode install also works.

**Touch ID is optional.** Every prompt is `LAPolicyDeviceOwnerAuthentication`,
which falls back to your account password on Macs without Touch ID, with the lid
closed, or over Screen Sharing.

**You don't need Node to build.** The web UI's build output
(`internal/web/dist`) is committed and embedded in the binary, so `make build`
and `go install` work without Node or npm.

### Only for development

| Requirement | Needed for | Check |
|---|---|---|
| **Node.js `^20.19.0` or `>=22.12.0`** with npm | `make ui`, which rebuilds the web UI after a change in `ui/`. These are the engine ranges of the locked Vite, `@vitejs/plugin-react` and oxlint. | `node -v` |
| **mandoc** | Linting the man page (`mandoc -Tlint docs/mac-secrets.1`). macOS ships it as `/usr/bin/mandoc`. | `command -v mandoc` |

## 1. Build

```sh
cd mac-secrets
make build
./bin/mac-secrets --version     # mac-secrets version v0.4.0-1-g505daa9
```

`make build` writes `bin/mac-secrets` (git-ignored). It strips debug info and
sets the version from `git describe --tags --always --dirty`, so an untagged or
modified tree shows a commit hash or a `-dirty` suffix.

Plain `go build ./cmd/mac-secrets` also works, but the binary then reports
version `dev`.

## 2. Put it on your PATH

Choose one option. All three give you a `mac-secrets` command in new shells.

### Option A: `make install` (into Go's bin directory)

```sh
make install                    # go install -> $(go env GOBIN), else ~/go/bin
```

Add that directory to `PATH` if it isn't there yet, in `~/.zshrc`:

```sh
export PATH="$(go env GOPATH)/bin:$PATH"
```

This copies the binary, so the installed command stays the same until you run
`make install` again.

### Option B: symlink the build output (follows every `make build`)

Link `bin/mac-secrets` into a directory that is already on your `PATH`.
`~/.local/bin` is a common choice:

```sh
mkdir -p ~/.local/bin
ln -sfn "$PWD/bin/mac-secrets" ~/.local/bin/mac-secrets
```

If `~/.local/bin` isn't on your `PATH`, add it to `~/.zshrc`:

```sh
export PATH="$HOME/.local/bin:$PATH"
```

From then on, each `make build` updates the command you run. This suits working
on mac-secrets itself. Don't move or delete the checkout, or the link breaks.

To link into `/usr/local/bin` instead (on `PATH` by default), use
`sudo ln -sfn "$PWD/bin/mac-secrets" /usr/local/bin/mac-secrets`.

### Option C: versioned builds with a `latest` link

Keep one directory per version under `release/` (git-ignored), point a
`latest` link at the one you use, and put `release/latest` on your `PATH`.
Rebuilding during development then can't change the command you rely on, and
rolling back is one `ln`.

```sh
v=$(git describe --tags --always --dirty)
make build
mkdir -p "release/$v"
cp bin/mac-secrets "release/$v/mac-secrets"
ln -sfn "$v" release/latest
```

In `~/.zshrc`, with the absolute path of your checkout:

```sh
export PATH="/path/to/mac-secrets/release/latest:$PATH"
```

To go back to an older build, run `ln -sfn v0.3.0 release/latest`.

### Check which binary runs

Open a new terminal (or `source ~/.zshrc`), then:

```sh
which -a mac-secrets            # the first line is the one that runs
mac-secrets --version
mac-secrets status              # database path, context, master key, auth method
```

`status` never prompts. On a fresh machine it reports `Master key: not created
yet`; the key and the database (`~/Library/Application Support/mac-secrets/secrets.db`)
are created on first use, or with `mac-secrets init`.

If `which -a` lists more than one `mac-secrets`, remove the ones you don't want
or reorder `PATH`. An older copy in `~/go/bin` from a previous `make install`
is the usual cause.

## 3. Man page, completion and agent skill (optional)

**Man page.** `make install-man` copies `docs/mac-secrets.1` to
`<bin dir>/../share/man/man1`, which `man` searches whenever `<bin dir>` is on
your `PATH`. The default bin directory is Go's (option A). For option B or C,
pass the directory you linked into:

```sh
make install-man                                  # option A
make install-man BINDIR="$HOME/.local/bin"        # option B, or C with ~/.local/bin on PATH
man mac-secrets
```

`man` maps only `PATH` entries that end in `/bin`, so `release/latest` alone
doesn't make the page findable. Either install it as above or set
`MANDIR=/some/dir/man1` and add `/some/dir` to `MANPATH`. Without installing,
`man ./docs/mac-secrets.1` reads it from the checkout.

**Shell completion** (completes secret, project and environment names without
prompting):

```sh
mac-secrets completion zsh > "${fpath[1]}/_mac-secrets"   # then open a new shell
```

`mac-secrets completion --help` covers bash and fish.

**Agent skill.** `make install-skill` symlinks `skills/mac-secrets` into
`~/.claude/skills` and `~/.agents/skills`, so Claude Code, Codex and other
agents that read `SKILL.md` learn to use the vault without reading secret
values. Set `SKILL_DIRS="..."` to link elsewhere. `make uninstall-skill`
removes the links.

## 4. The Keychain prompt after a rebuild

The binary is ad-hoc signed, so every build with different bytes has a new code
identity. The Keychain item that holds the master key trusts the binary that
created it. The first time a new build reads the key, macOS asks whether
`mac-secrets` may use that Keychain item. Enter your login password and choose
**Always Allow**. This is a Keychain access dialog, separate from the Touch ID
sheet that mac-secrets shows for reveals.

With option B, expect this after `make build` whenever the code changed. If you
choose **Deny**, commands fail with a Keychain read error until you run the
command again and allow it.

## 5. Updating

```sh
git pull
make build          # option B: done
make install        # option A
                    # option C: repeat the release/ steps
make install-man    # if the man page changed (same BINDIR as before)
```

The database schema migrates automatically on first open. Run `mac-secrets
--version` to confirm the new build is the one on your `PATH`.

## 6. Uninstalling

```sh
rm "$(go env GOPATH)/bin/mac-secrets"      # option A (or $(go env GOBIN)/mac-secrets)
rm ~/.local/bin/mac-secrets                # option B
rm -r release/                             # option C, then remove the PATH line
make uninstall-skill
```

Remove the man page from wherever `make install-man` put it. This leaves your
secrets in place. To delete them as well, remove the database directory
`~/Library/Application Support/mac-secrets/` and the Keychain items with
service `mac-secrets` (Keychain Access, or
`security delete-generic-password -s mac-secrets`, once per item). Deleting the
master key makes the database unreadable, so export anything you want to keep
first.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `zsh: command not found: mac-secrets` | The install directory isn't on `PATH` in this shell. Check `echo $PATH`, fix `~/.zshrc`, open a new terminal. |
| `mac-secrets --version` shows an old version | Another copy comes first on `PATH`. Run `which -a mac-secrets`. |
| `xcrun: error: invalid active developer path` | The Command Line Tools are missing. Run `xcode-select --install`. |
| `undefined: auth.New` / `undefined: keychain.New` | cgo is off. Run `go env -w CGO_ENABLED=1`, or unset `CGO_ENABLED`, and make sure you aren't cross-compiling (`GOOS` must be `darwin`). |
| `go: go.mod requires go >= 1.27.4` | Your Go is older and toolchain downloads are off. Upgrade Go, or set `GOTOOLCHAIN=auto`. |
| A Keychain read error (such as `OSStatus -25293`) after a rebuild | The new build was denied Keychain access. Run the command again and choose **Always Allow** (see [section 4](#4-the-keychain-prompt-after-a-rebuild)). |
| `man: no entry for mac-secrets` | See the man page notes in [section 3](#3-man-page-completion-and-agent-skill-optional). |
| `make ui` fails with an engine error | Node is too old. Use Node 20.19+ or 22.12+. |
