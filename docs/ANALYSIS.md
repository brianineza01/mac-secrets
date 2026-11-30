# mac-secrets: requirements analysis

Revision analysed: `main` @ `541041f` (clean tree), 2026-11-24. Spec: `docs/REQUIREMENTS.md`
(REQ-1..REQ-16). Reference implementation for REQ-1: `ks` (88-line bash script, `ks:1-88`, `test.sh`).

**How to read the evidence tags**

| Tag | Meaning |
|---|---|
| **V** | Verified by me: I ran it (Appendix A) or traced the code path line by line (cited). |
| **T** | Proven by an existing repo test (named, with line). |
| **P** | Proven by a throwaway probe I wrote and ran **outside** the repo (a copy under the scratch dir). Not part of the repo. |
| **I** | Inferred; not exercised. |
| **HW** | Depends on hardware or OS UI (Touch ID sheet, NSPasteboard, Keychain ACL dialogs, interactive shells). I was not allowed or able to exercise it. |

Paths are relative to the repo root. `file:line` refers to `541041f`.

---

## 1. Summary

- **Status: 9 Met, 3 Partially met, 4 Needs manual verification, 0 Not met.** `go build ./...`, `go vet ./...`,
  `gofmt -l .` and `go test ./...` (also with `-race`) are clean. Statement coverage: cli 80%, store 78%, vault 79%,
  crypto 90%, dotenv 96%, tfvars 86%. `auth`, `clipboard` and `cmd` have no tests, so the hardware layer has no automated coverage.
- **The central security property is well enforced in software.** There are only three `crypto.Open` call sites
  (`vault.go:86`, `:349`, `:434`) and every path that outputs a plaintext value goes through `Vault.Reveal`, which calls
  `Authenticate` (`vault.go:425`) before it touches the Keychain or decrypts. Every mutation gate has a test showing a
  refused prompt leaves the data unchanged, and for update/set/rm/rename/env rm/project rm also the audit log
  (`TestMutationAuthentication`, `vault_test.go:342`; `import --overwrite` is covered for data only, `TestImport` `:252-270`).
- **Nothing in the repo shows the real Touch ID sheet, Keychain ACL behaviour, NSPasteboard clearing or an
  interactive shell session was ever observed, and the README has no "verified by hand" section** (REQ-15 asks for one).
  REQ-4, 5, 11 and 14 stay "Needs manual verification" until Section 6 is run.
- **Top risks.** (1) The hardware paths above. (2) `inject` overwrites a same-named shell variable and `eject` then *unsets*
  it instead of restoring it. Reproduced with the real hook text in zsh and bash; a secret named `PATH` would break the shell.
  (3) Simultaneous first opens of a **new** database fail in 17-35% of invocations (2 and 12 processes; migration race,
  `table meta already exists` / `database is locked`), though nothing is lost. The master-key race itself is handled: 8
  parallel first `add`s all succeeded and left exactly one Keychain item.
- **Smaller, concrete gaps.** The audit of reveals is fail-open (a failed audit write only prints a warning). The REQ-1 key-name error lacks
  ks's trailing period and the value is prompted for before the existence check. README says `run` skips non-identifier names but
  the code passes them through unless `--prefix`/`--lowercase` is set. `--tf` writes `TF_VAR_*` variables into `.tfvars` output,
  which real Terraform warns about. Hints leak 3 characters of generated 8-digit numerics.
- **Owner decisions needed** (details in Sections 2 and 4): scope of "same error text as ks" (REQ-1); whether the 8-character hint
  threshold should also cover generated values (REQ-8); what "Terraform secrets" and `--tf` should mean for `.tfvars` (REQ-13);
  whether `eject` should restore previous values and whether reserved names should be refused (REQ-14); whether REQ-16 covers
  first-open races and fail-open auditing.

---

## 2. Traceability matrix

Status values: **Met** (code plus test or precise trace, no hardware step needed), **Partially met**, **Not met**,
**Needs manual verification** (software side verified, outcome depends on HW). "DECISION" marks an ambiguity the owner must resolve.

| REQ | Status | Evidence | Notes |
|---|---|---|---|
| **REQ-1** Go rewrite, ks parity | **Partially met** | Commands registered `root.go:51-62` (no `version`, V). Key rule `store.go:49-53`, enforced `secrets.go:74-76,134-136,219-221`. Value input order generate > arg > TTY prompt > stdin `secrets.go:39-56`. `show` adds `\n` only on TTY `secrets.go:156-159`. `add` existing / `update` missing `vault.go:266-268,280`. `ls` piped = names `secrets.go:271-282`. Tests: `TestKsParity` (`cli_test.go:111`), `TestPromptedAndGeneratedValues` (`:183`), `TestListShowsHintsAndTimestamps` (`:205`), `TestPipedListAllIncludesRemoved` (`:443`). Ran: add/ls/`version` (exit 1). TTY newline: probe P4. | **Gaps (V/P):** (a) The key-rule error prints `Specify a key of letters, digits, dots, dashes and underscores` with **no trailing period**; `ks:10` ends with `.`. Source `secrets.go:75` + `FormatError` `root.go:68-74` (adds `.` only for `ErrExists`/`ErrNotFound`). The test uses a substring match (`cli_test.go:133`), so it cannot catch this. (b) `add`/`update` read the value (hidden prompt) **before** checking existence (`secrets.go:77-81`); ks checks first (`ks:17-21`). Shown with a pty run and probe P5. (c) ks's other texts (`Secret "x" already exists in keychain.`) differ from `Secret "x" in default/default: already exists.` (ks `test.sh:40,44` pins them). (d) `--version` flag exists (`root.go:31`) although `version` is not a command. (e) `cp` of a non-UTF-8 value errors (`clipboard_darwin.m:7-8`). **DECISION:** does "same error text as ks" mean only the key-rule message (as written) or all ks messages? |
| **REQ-2** Random generation | **Met** | `crypto/random.go:36-66` (rejection-sampled `rand.Int` `:59`; hex/base64 take bytes like `openssl rand -hex N`). Shared flags `secrets.go:23-35`, used by add/update/set via `valueCmd` `:60-95`. Standalone `generate` `:545-568`. Tests: `TestRandom` (`crypto_test.go:81`), `TestPromptedAndGeneratedValues` (`cli_test.go:183`). Ran: `add GEN -g -c hex -l 32` -> 64 hex chars; `generate -c numeric`; unknown charset error. | `update -g` / `set -g` share the flag registration (traced) but have no dedicated test. |
| **REQ-3** Projects and environments | **Met** | Store: `CreateProject` `store.go:322`, `CreateEnv` `:465`, `DeleteProjectChecked` `:420`, `DeleteEnvChecked` `:551`. Vault: `Resolve` `vault.go:150`, `Use` `:202`, `RemoveEnv`/`RemoveProject` `:358-396`. Flags/env vars `app.go:142-163`, `root.go:41-43`. Fresh DB bootstrap `store.go:179-194`. `--force` `projects.go:104,230`. Tests: `TestProjectsEnvsAndContext` (`cli_test.go:230`), `TestSelectionPrecedence` (`:370`), `TestResolveAndUse` (`vault_test.go:149`), `TestBootstrapAndPermissions` (`store_test.go:42`). Ran: precedence of `-p/-e`, env vars and saved context; `-p myapp` with several envs errors. | One corner: `env rm`/`project rm` of an environment holding only *soft-deleted* rows needs no `--force`, no prompt, and cascade-deletes those rows (`migrations.go:37`), so REQ-9's "metadata kept" is not true there (events survive). |
| **REQ-4** Touch ID / password to reveal | **Needs manual verification** (software Met) | Policy `LAPolicyDeviceOwnerAuthentication` at `auth_darwin.go:52-54`; error mapping `:104-114`; exit 1 `main.go:16-17`. Gate `vault.go:425` precedes `masterKey` `:428` and `crypto.Open` `:434`. All callers of `Reveal`: `secrets.go:137` (show, cp), `:450` (export), `:523` (run), `session.go:92` (shell, `__inject-script`) (V, exhaustive grep). Interface `auth.go:18-24`, `Fake` `:34-47`. Tests: `TestAddRevealRequiresAuth` (`vault_test.go:28`), `TestKsParity` (`cli_test.go:146-148`), `TestExportAndRun` (`:335-340`), `TestSessionShell` (`session_test.go:45-50`), `TestInjectScriptSafeAndRefused` (`:132-136`), `TestRevealsAndUpdatesPrompt` (`cli_test.go:158`, asserts add/update/set/ls/history/status prompt only where expected). Probe P3: a refused `cp` leaves the clipboard untouched and schedules nothing. | **HW:** that the sheet really appears for this bare CLI binary, that "Use Password..." works, that Cancel maps to a non-zero exit. Checklist M2-M4. A missing key fails *before* any prompt (ran: `show missing`). |
| **REQ-5** Touch ID for change/remove | **Needs manual verification** (software Met) | `Update` `vault.go:279-291`, `Set` `:294-301`, `Remove` (one prompt for many) `:304-326`, `Rename` `:329-355`, `RemoveEnv`/`RemoveProject` (prompt only if active secrets) `:358-396`, `Import` overwrite `:549-557`. Tests: `TestMutationAuthentication` (`vault_test.go:342-415`) asserts, per operation, exactly one prompt, canceled = secrets **and events** identical, new keys and empty removals never prompt. `TestRenameAndMultiRemoveCommands` (`cli_test.go:531`), `TestImportNewOverwriteConflictAndDryRun` (`:554`). | Same HW dependency as REQ-4. Refusal paths are tested at vault level only; the CLI just forwards the error (traced). The interpretation (every destructive op prompts) is applied consistently, so no change is needed unless the owner disagrees. |
| **REQ-6** Keychain access control deferred | **Met** | README `:315-343` explains the model ("enforced by mac-secrets, not by cryptography"), why `SecAccessControl` was not used, and the upgrade path. The upgrade claim holds: only `vault.go:70,106,111` use `keychain.Store` (`keychain.go:16-22`) (V). | The `-34018`/entitlement statement is not verified here (I). README line 8 ("Touch ID or password protects secrets") reads stronger than `:338-343`; consider a caveat. |
| **REQ-7** Encrypted storage | **Met** | AES-256-GCM, random nonce `crypto.go:46-74`; AAD env id + name `vault.go:44-46`; master key in login Keychain `vault.go:59-124`, `keychain_darwin.go:45-56`; DB path `app.go:93-109` (flag `root.go:43`, env `app.go:105`); pure-Go driver `modernc.org/sqlite` (`go.mod`); migrations `migrations.go:10-93`; justification README `:292-313`. Tests: `crypto_test.go:11-63`, `TestMasterKeyChecks` (`vault_test.go:111`), `TestCiphertextBoundToName` (`:136`), store tests. Ran (V): none of 5 stored plaintexts occur in `secrets.db`; ciphertext length = plaintext + 29; real login-Keychain item created (service `mac-secrets-analysis`); DB `0600`, new parent dirs `0700`; `--db` beats `MAC_SECRETS_DB`; default path = `$HOME/Library/Application Support/mac-secrets/secrets.db` (`os.UserConfigDir`, tested with a fake HOME). | `--db` has no repo test (the harness sets only `MAC_SECRETS_DB`, `cli_test.go:49`). Ciphertext length discloses plaintext length (+29); not in README's plaintext list. |
| **REQ-8** 3-char hint | **Met** | `crypto.go:77-96` (first 3 runes, none if < 8 runes or invalid UTF-8); stored `vault.go:257-260`, import `:569-572`; `--no-hint` `secrets.go:34`, `import.go:103`; README `:345-350` documents the leak. Tests: `TestHint` (`crypto_test.go:65`), `TestListShowsHintsAndTimestamps` (`cli_test.go:205`), `TestImportFlags` (`:710-713`). Ran: hints `sk-`, `pos`, `f8e` visible in `ls` without prompt; `PIN` (4 chars) none. | **DECISION:** the 8-char threshold is the implementer's interpretation. 3 of 8 characters is 37.5% of an 8-char secret; probe P7 produced `888…` for a generated 8-digit PIN. See M6. |
| **REQ-9** Timestamps, soft delete, history | **Met** | Schema `migrations.go:35-63` (created/updated/deleted_at, append-only triggers); events `store.go:251` written by add `:676`, update `:694`, remove `:717`, rename `:755-758`, project/env `:348,360,487,580,587,459`; reveals `vault.go:441-445`; `history` `secrets.go:315-388`; `ls -a` `:250-313`; remove wipes ciphertext/hint `store.go:710`. Tests: `TestSecretLifecycle` (`store_test.go:121`), `TestEventsAppendOnly` (`:215`), `TestHistory` (`cli_test.go:286`), `TestPipedListAllIncludesRemoved` (`:443`), tail of `TestProjectsEnvsAndContext` (`:277-283`). | Caveat (P): the reveal audit is **fail-open** (probe P6: with an audit-blocking trigger `show` still printed the value and only warned on stderr). Refused or failed authentications are not logged. See M2. |
| **REQ-10** Rename | **Met** | `Rename` `vault.go:329-355` (missing old, existing new, invalid new all fail before the prompt); atomic re-seal under the new AAD `store.go:726-760`; CLI `secrets.go:234-248` (alias `mv`). Tests: `TestRenameRebindsAndRecordsHistory` (`vault_test.go:417`: same row id, `created_at`, hint; history under both names; old ciphertext no longer decrypts under the new name), `TestRenameAndMultiRemoveCommands` (`cli_test.go:531`). | Within one environment only, as specified. |
| **REQ-11** Clipboard auto-clear | **Needs manual verification** (software Met) | `cp` `secrets.go:165-204` (default 45s `:202`; env var `:171-179`; `0` disables `:191`; invalid value fails before the prompt `:170-182`). Detached helper `clipboard.go:14-31` gets only change count and delay (`:33-35`), `Setsid`, stdio to `/dev/null`. Pasteboard `clipboard_darwin.m:4-30` (concealed and transient markers `:12-13`, clear only if `changeCount` equal `:26`). Tests: `TestClipboardClearConfiguration` (`cli_test.go:502`), `TestClipboardHelperArguments` (`:546`). | **HW:** real `changeCount` semantics, marker honoured by clipboard managers, helper survives closing the terminal. Marker types are added after `setString` (`.m:11-13`), not in one `declareTypes`, so a polling manager could briefly see a plain entry (I). Checklist M5. |
| **REQ-12** `.env` import | **Met** | Parser `dotenv.go:59-442` (BOM `:64`, CRLF `:141-158`, export `:295-310`, inline comments `:416-425`, quotes `:242-262`, escapes `:369-396`, multiline); expansion `:444-562`; canonical writer `:84-103`; CLI `import.go:19-106`; all-or-nothing `vault.go:498-579` + `store.ImportSecrets` `:781-824`. Tests: `TestParseSyntax` (`dotenv_test.go:13`, 34 cases incl. BOM/CRLF/backtick/multiline), `TestExpand` (`:82`), `TestSkipInvalid` (`:145`), `TestFormatRoundTrip` (`:161`), `TestExportImportRoundTrip` (`cli_test.go:746`), `TestImportNewOverwriteConflictAndDryRun` (`:554`), `TestImportFlags` (`:635`), `TestImportSecretsAtomic` (`store_test.go:345`). Ran (V): CRLF + BOM + `export` + inline comment + `KEY: value` + quotes sample: dry-run, import, re-import aborts naming all 5 keys, `--skip-existing`. | `export -f dotenv` round-trips for every string tested, including NUL and invalid UTF-8 (`dotenv_test.go:161-199`). |
| **REQ-13** Terraform | **Met** (as interpreted) | `tfvars/tfvars.go` (parse HCL/JSON `:103-213`, writer via hclwrite `:94-101`); `export -f tfvars\|tfvars-json` `secrets.go:459-486`; `--prefix/--lowercase/--tf` `session.go:23-44`, used by export/run/shell/inject. Tests: `TestParseHCL`, `TestParseRejects`, `TestSkipNonString`, `TestParseJSON`, `TestFormatRoundTrip` (`tfvars_test.go`), `TestPrefixAndLowercase` (`cli_test.go:788`), `TestSessionShell`/`TestSessionMappingAndStatus` (`session_test.go:17,73`), `TestImportAutoFormat` (`cli_test.go:720`). Ran (V): `import` of `.tfvars` errors on a number and with `--skip-invalid` imports 2 and skips 1. **Real Terraform** (v1.17.2, darwin_arm64) read a `tfvars.Format` file (P): `${var.x}` and `%{if}` came back literal; `TF_VAR_my-dash` env var works; `TF_VAR_PLAIN` does not satisfy `plain` (case-sensitive). | **DECISION:** the owner's words were "it can also support Terraform secrets"; the implementation reads that as tfvars/JSON import-export plus `TF_VAR_` injection. `--tf` into a `.tfvars` file emits `TF_VAR_x = ...`, which Terraform reports as `Warning: Value for undeclared variable` (P2, real terraform). See M5. |
| **REQ-14** Session injection | **Needs manual verification** (software Met) | One prompt: `session.go:87-106` -> `Reveal`. `shell` `session.go:116-149` (exec `$SHELL -i`, adds `MAC_SECRETS_SESSION`). `inject` via hook `:187-216` + hidden `__inject-script` `:157-185`; `eject` `:199-212`; hook-less error `:230-238`. Nothing written to disk (no file I/O in `session.go`; values go via exec env or a captured pipe) (V). Tests: `TestSessionShell` (`session_test.go:17`), `TestSessionEnvironmentReplacement` (`:53`), `TestInjectScriptSafeAndRefused` (`:102`, executed in `/bin/sh`), `TestShellHooks` (`:148`; zsh 5.9 and bash 3.2 subtests ran and passed, using a stub binary). | **HW:** real Touch ID inside `$(...)`, real interactive shells and rc files, closing the terminal. **Behaviour to decide (V, ran with real hook text in zsh and bash):** `inject` overwrites a pre-existing variable and `eject` **unsets** it rather than restoring it. See M3. `mac-secrets -p x -e y inject` (flags before `inject`) errors; only `inject -p x -e y` works (V, ran). fish unsupported as documented (`hook fish` errors, V). |
| **REQ-15** Process and verification | **Partially met** | `go build ./...`, `go vet ./...`, `gofmt -l .`, `go test ./...`, `go test -race ./...` all pass (V). No remote exists, so nothing was pushed (`git remote -v` empty); history is sensible commits on `main`. Test isolation: harness uses `keychain.Memory`, `auth.Fake`, stub clipboard and a temp DB (`cli_test.go:39-88`); real Keychain test is opt-in (`keychain_darwin_test.go:16-21`, shown `SKIP`). Running the whole suite with `HOME` redirected created no `mac-secrets` directory or `.db` file (V). | **Missing:** "The README states what was and was not verified by hand" (`REQUIREMENTS.md:139`). `grep -i "verified\|by hand\|manual" README.md` finds nothing. The REQUIREMENTS doc is the only place the statement exists, as a requirement. Fix = run Section 6, then add a short README section. |
| **REQ-16** Robustness | **Partially met** | (1) Master key: create-then-install, loser deletes its item `vault.go:92-124`, `store.InstallMasterKey` `store.go:221-235`; `TestConcurrentFirstUseKeepsOneKey` (`vault_test.go:304`), `TestInstallMasterKeyOnce` (`store_test.go:400`); ran 8 parallel `add`s on one DB: all exit 0, exactly one new Keychain item (V). (2) Wrong-env writes: `checkEnv` `store.go:642-653`; `TestStaleEnvIdentityRejected` (`:318`). (3) URI paths + 0600: `store.go:116-143`; `TestURIMetacharactersInPath` (`:264`), `TestExistingFilePermissionsTightened` (`:294`), fresh `-wal`/`-shm` modes `0600` (P9). (4) Safe to source: `TestDotenvSafeToSource` (`cli_test.go:461`), `TestFormatSafeToSource` (`dotenv_test.go:201`), `TestInjectScriptSafeAndRefused`. (5) Write errors: `TestOutputErrorsPropagate` (`cli_test.go:425`). | **Gap (V):** simultaneous first opens of a *new* database fail: 20/120 (12 procs), 28/80 and 8/40 (2 procs) invocations with `migration 1: table meta already exists` or `database is locked (5)`; an existing DB: 0/60. `migrate` reads `user_version` outside the transaction (`migrations.go:69-76`). The repo concurrency test opens the stores sequentially (`vault_test.go:308-315`). A crash between `Keys.Add` (`vault.go:106`) and install (`:109`) leaves an unreferenced Keychain item (I; unavoidable without cross-store atomicity). **DECISION:** the literal bullet ("master key never lost or orphaned") is met; I count first-open failures as part of the intent. |

Counts: **Met 9** (2, 3, 6, 7, 8, 9, 10, 12, 13), **Partially met 3** (1, 15, 16), **Not met 0**,
**Needs manual verification 4** (4, 5, 11, 14).

---

## 3. How it works

### 3.0 Components and where secrets exist

```
 owner --argv / env / stdin / hidden TTY prompt-->  mac-secrets process      (PLAINTEXT in memory while running)
                                                     |
   cmd/mac-secrets/main.go:12  ->  cli (cobra, App holds all I/O + platform deps, app.go:38-64)
                                         |
                                         v
                                       vault  (master key, context, add/update/reveal/import)   vault.go
                                      /   |   \
                                     /    |    \
                           store (SQLite)  |     auth (LAContext)  --> macOS Touch ID / password sheet
                      secrets.db, 0600     |
         --------------------------------  |
         PLAINTEXT on disk:                |   crypto (AES-256-GCM, AAD = env id + key name)
           project/env/key names           |
           timestamps, audit events        +-> keychain (Security framework) --> login Keychain item
           3-char hint                                                           "master-key-<random>" = master key
           ciphertext LENGTH (= len + 29)                                        (Keychain-protected; ACL trusts the
         ENCRYPTED on disk:                                                       creating binary)
           ciphertext = 0x01 | nonce | AES-GCM(value)

 After Reveal, plaintext leaves the process only through one of:
   stdout (show/export/__inject-script) --> terminal, pipe, or a file YOU chose
   NSPasteboard (cp)                    --> until cleared (45 s default) or overwritten
   exec env (run/shell)                 --> child process and its children (syscall.Exec replaces mac-secrets)
   hook function: $(mac-secrets __inject-script) -> eval -> current shell env  (until eject / shell exit)
```

Where plaintext exists:

| Place | What | Lifetime | Source |
|---|---|---|---|
| mac-secrets memory | decrypted values, master key | until exit; `run`/`shell` `exec` so the process is gone | `vault.go:432-439`, `secrets.go:534-535` |
| Clipboard | one value | cleared after delay if unchanged | `clipboard_darwin.m:4-30` |
| Child env (`run`, `shell`) | all selected secrets | child lifetime; readable by same-user tools (`ps eww`, README `:128-130`) | `session.go:56-72` |
| Current shell env (`inject`) | all selected secrets | until `eject`/exit; inherited by every child | `session.go:157-185` |
| stdout / files (`export`, `show`) | values | forever, in your file | `secrets.go:488` |
| argv / shell history | `add K value` | in history | README `:356-358` |
| `secrets.db` | names, hints, timestamps, audit, ciphertext length | permanent | `migrations.go:10-65` |
| Login Keychain | master key (base64) | permanent | `vault.go:106` |
| **Not on disk** | session variables, inject script (captured by `$(...)`) | | no file I/O in `session.go` (V) |

### 3.a First run and master-key creation

1. `main.go:12-13` builds `App` (`app.go:67-90`: real stdin/stdout, `clipboard.Write`, `auth.New()`, `keychain.New()`) and the command tree (`root.go:13-65`).
2. Any command that needs data calls `App.Vault()` (`app.go:112-126`). DB path: `--db`, else `MAC_SECRETS_DB`, else `~/Library/Application Support/mac-secrets/secrets.db` (`app.go:101-109`).
3. `store.Open` (`store.go:111-159`): `MkdirAll 0700` (`:116`), create file `0600` and chmod `-wal`/`-shm` (`:121-130`), DSN pragmas `foreign_keys`, `busy_timeout(5000)`, WAL, `secure_delete`, `_txlock=immediate` (`:132-143`), `SetMaxOpenConns(1)` (`:148`), `migrate` (`migrations.go:67-93`, `PRAGMA user_version`), `bootstrap` (`store.go:179-194`) creates project `default`, env `default`, saves it as the context. `bootstrapped=1` stops it being recreated.
4. **No master key exists yet.** `status` prints "not created yet" (`projects.go:329-332`, V). It is created on the first operation that needs it: `seal` (`vault.go:249`, for add/update/set), `Import` that writes (`:559`), or `mac-secrets init` (`projects.go:352-382` -> `Init` `vault.go:127-137`).
5. `createMasterKey` (`vault.go:92-124`): 32 random bytes (`crypto.go:25-31`); account `master-key-<16 random bytes hex>`; a key-check ciphertext (`:102`); `Keys.Add` with the base64 key (`:106` -> `SecItemAdd`, `keychain_darwin.go:45-56`, never overwrites); then `InstallMasterKey` (`store.go:221-235`: `INSERT ... ON CONFLICT DO NOTHING` in an immediate transaction). If another process won, the loser deletes its own Keychain item (`vault.go:111`) and re-reads the winner via `masterKey(false)` (`:121`). Order matters: the Keychain item always exists before the DB references it.
6. Later uses: `masterKey` (`:59-90`) reads `key_id`, `Keys.Get` (`:70`), decodes and length-checks (`:77-80`), and verifies the key-check ciphertext (`:81-88`); a wrong key gives "does not match this database" (`TestMasterKeyChecks`).
7. Keychain service = `MAC_SECRETS_KEYCHAIN_SERVICE` or `mac-secrets` (`app.go:124`, `vault.go:35-40`). Item is in `login.keychain-db`, label `mac-secrets master key` (V: `security find-generic-password -s mac-secrets-analysis`).

### 3.b `add`

`addCmd` (`secrets.go:97-102`) -> `valueCmd` (`:60-95`): `a.target()` resolves the env (`app.go:166-174`) -> key-name check (`:74`) -> `readValue` (`:39-56`: `-g` generator, else argument, else hidden prompt if stdin is a TTY, else stdin byte for byte) -> `Vault.Add` (`vault.go:265-276`): existing-key check (`:266`), then `seal` (`:245-262`): validate name, `masterKey(true)` (first-run creation), `crypto.Seal` with AAD `mac-secrets:v1|env:<id>|key:<name>` (`:44-46`, `crypto.go:46-57`), 3-char hint unless `NoHint` -> `Store.InsertSecret` (`store.go:656-678`): immediate transaction, `checkEnv`, uniqueness count, insert, `secret.add` event. **No `Authenticate` call**: adding a new key never prompts (V, ran). Result goes to stderr: `Added "K" in project/env`.

### 3.c `show` and `cp`

- `showCmd` (`secrets.go:144-163`) -> `a.reveal` (`:129-142`) -> `Vault.Reveal` (`vault.go:401-447`):
  1. Look up the secret first; a missing/removed/invalid name fails **before** any prompt (`:410-420`, V ran `show missing`).
  2. `Auth.Authenticate(reason)` (`:425`) -> `LocalAuth.Authenticate` (`auth_darwin.go:116-126`) -> `ms_authenticate` (`:40-68`): `canEvaluatePolicy`, `evaluatePolicy:LAPolicyDeviceOwnerAuthentication` (`:52`), blocks on a semaphore (`:62`). Cancel/failure maps to `ErrCanceled`/`ErrFailed`/`ErrUnavailable` (`:104-114`); `main.go:16-17` prints it and exits 1. Nothing was decrypted.
  3. On success: `masterKey(false)` (Keychain read), `crypto.Open` per secret with the same AAD (`:434`), one `secret.reveal` event per secret with the purpose as detail (`:441-445`; a failed audit write only prints a warning to `os.Stderr`).
  4. `show` appends `\n` only when stdout is a TTY (`secrets.go:156-158`) and returns the write error (`:159`).
- `cpCmd` (`secrets.go:165-204`): delay is the flag (default 45s `:202`), or `MAC_SECRETS_CLIP_TIME` when the flag was not given (`:171-179`); an invalid value fails before any prompt. Then `reveal(..., "copy")` -> `a.Clipboard` = `clipboard.Write` (`clipboard_darwin.go:21-31` -> `.m:4-19`: `clearContents`, `setString`, add empty `org.nspasteboard.ConcealedType` and `TransientType`, return `changeCount`) -> if delay > 0, `LaunchClipboardClear(count, delay)` (`clipboard.go:14-31`) re-executes the same binary as `__clipboard-clear --change-count N --after D`, detached (`Setsid`), stdio `/dev/null`. The helper sleeps then calls `ClearIfUnchanged(N)` (`.m:21-30`): clears only if `changeCount == N`. The secret is never in the helper's arguments (`TestClipboardHelperArguments`).

### 3.d `update`, `rm`, `rename`, env/project removal

- `update`/`set` (`secrets.go:104-120`): the **new value is read first** (`:77`), then `Vault.Update` (`vault.go:279-291`): existence check (`:280`), `Authenticate` (`:283`), `seal`, `Store.UpdateSecret` (`store.go:681-696`). `set` picks `Add` or `Update` after an existence check (`:294-301`), so `set` of a new key does not prompt.
- `rm` (`secrets.go:206-232`) -> `Remove` (`vault.go:304-326`): all names must exist and be unique, then **one** prompt for all (`:322`), then `RemoveSecrets` (`store.go:703-723`): one transaction; ciphertext and hint are set to NULL/empty, `deleted_at` set, one `secret.remove` event each.
- `rename` (`secrets.go:234-248`) -> `Rename` (`vault.go:329-355`): validate new name, old exists, new free, **prompt** (`:341`), `masterKey(false)`, then `RenameSecret` (`store.go:726-760`) re-seals the ciphertext under the new AAD inside the transaction and writes two events (`to NEW`, `from OLD`).
- `env rm` / `project rm` (`projects.go:215-239`, `:85-114`): CLI requires `--force` if active secrets exist (`:230`, `:104`); `RemoveEnv`/`RemoveProject` (`vault.go:358-396`) prompt only if the active count > 0 (`:363`, `:387`); the store re-verifies the count and identity inside the transaction (`store.go:551-565`, `:420-461`), logs `secret.remove` for each active secret and deletes the rows (cascade, `migrations.go:26,37`). A refused prompt returns before any write.

### 3.e `import` (.env and .tfvars) and `export`

- `import` (`import.go:19-106`): read file or stdin (`:108-115`) -> format (`:117-137`: `.json`->json, `.tfvars`->tfvars, anything else and stdin->dotenv; `--expand` only for dotenv) -> parse (`:144-189`) with `dotenv.ParseWith` or `tfvars.ParseWith` (non-string values are errors unless `--skip-invalid`; blocks always error) -> `prepareImport` (`:193-220`: `--strip-prefix` then `--prefix`, invalid names error or skip, duplicate keys: last wins with a warning) -> `target()` -> `Vault.Import` (`vault.go:498-579`): classify each name as add/update/skip (`:522-542`); an existing key without `--overwrite`/`--skip-existing` aborts everything (`:543-545`); `--dry-run` returns here, no prompt (`:546`); if at least one update, **one** prompt `overwrite N secrets in env` (`:549-557`); seal all, then `Store.ImportSecrets` writes everything in one transaction with one event per secret (`store.go:781-824`). New keys only: no prompt (V ran).
- `export` (`secrets.go:428-497`): validate the format, `target()`, one `Reveal(..., "export")` for all (or named) secrets, `mapSecrets` (`session.go:23-44`: apply `--lowercase`/`--prefix`, add `TF_VAR_<lowercase name>` for `--tf`, error if two secrets collide, skip with a warning names invalid for the format), render (`json`/`tfvars-json` map; `shell` `export K='v'` via `shellQuote` `:499-501`; `tfvars` via hclwrite `tfvars.go:94-101`; `dotenv` via `dotenv.Format` `:94-103`), then a single `a.Stdout.Write` (`:488`) so a failed write is an error.

### 3.f `run`, `shell`, `inject` / `eject`

- `run` (`secrets.go:503-543`): `LookPath` first (`:515`), `target()`, `Reveal(env, keys, "run")` (one prompt), `mapSecrets` with the validity rule at `:527-529`, `mergeEnvironment` (`session.go:56-72`, replaces inherited variables of the same name), `a.Close()`, `syscall.Exec` (`app.go:86`). The secrets live only in the child's environment.
- `shell` (`session.go:116-149`): `$SHELL` (default `/bin/zsh`), `sessionSecrets(..., "shell")` (`:87-106`, one prompt, rejects secrets that map to `MAC_SECRETS_SESSION`/`MAC_SECRETS_INJECTED`), adds `MAC_SECRETS_SESSION=project/env`, `exec $SHELL -i`. Exiting the shell ends the session; the parent shell never saw the values.
- `inject`/`eject` need the hook: `eval "$(mac-secrets hook zsh|bash)"` defines a function `mac-secrets` (`session.go:187-216`). `inject` runs `command mac-secrets __inject-script "$@"` inside `$(...)` (`:193`); the hidden command (`:157-185`) authenticates once (`sessionSecrets(..., "inject")`) and prints a script: `cleanupScript` (unset previously injected names, `:151-155`), `export NAME='value'` per secret (`:169`), `MAC_SECRETS_INJECTED='A B C'` and `MAC_SECRETS_SESSION` (`:172`); the function `eval`s it (`:194`). `eject` (`:199-212`) unsets each name in `MAC_SECRETS_INJECTED` that matches `^[A-Za-z_][A-Za-z0-9_]*$`, then unsets the two meta variables. Without the hook, `inject`/`eject` just print "a program cannot change its parent shell" (`:230-238`, V ran). The hook's local variables do not leak (V: `_mac_secrets_script` unset after use in zsh and bash).

### 3.g Context resolution (project and environment)

1. **Flags** (`root.go:41-43`): `-p project` or `-p project/env`, `-e env`.
2. **Environment variables** (`app.go:28-34`): `MAC_SECRETS_PROJECT` (may be `project/env`), `MAC_SECRETS_ENV`.
3. `selection()` (`app.go:142-163`): project = flag, else env var. env = `-e`, else the env part of `-p`, else the env part of `MAC_SECRETS_PROJECT` (only when `-p` is absent), else `MAC_SECRETS_ENV`. `TestSelectionPrecedence` (`cli_test.go:370`) pins this; V ran flag > env var > saved.
4. `Vault.Resolve` (`vault.go:150-168`): empty project -> saved project (`meta.current_project`); empty env -> `defaultEnv` (`:170-189`): the saved env name if the project has one with that name, else the only environment, else an error asking you to choose.
5. **Saved context**: `use` (`projects.go:246-282` -> `Vault.Use` `vault.go:202-220`) writes both meta keys atomically (`store.go:238-247`). Removing the current env/project clears it (`ForgetIfCurrent` `vault.go:224-236`).
6. `history` with explicit project **and** env skips the existence check so removed environments can be inspected (`secrets.go:335-339`).

---

## 4. Requirement conflicts and interpretation risks

1. **"Same error text as ks" (REQ-1) vs code vs README.** The key-rule message lacks ks's final period (`ks:10` vs `secrets.go:75`, V ran). README `:267-269` says the key rule "follows the same rule as ks" without mentioning other texts. The "already exists"/"not found" messages include `project/env` and a different shape from ks (`test.sh:40,44`). *Owner decides the scope of "same text".*
2. **What prompts, and when.** Matrix (V = ran or traced):

   | Never prompts | Prompts once |
   |---|---|
   | `add` / `set` of a new key, `import` of only new keys, `import --skip-existing`, `import --dry-run` (even with `--overwrite`), `ls`, `history`, `status`, `generate`, `hook`, `completion`, `init`, `use`, `project add/ls`, `env add/ls`, `project rm`/`env rm` of an environment with 0 active secrets | `show`, `cp`, `export`, `run`, `shell`, `__inject-script`, `update`, `set` of an existing key, `rm` (any number of keys), `rename`, `import --overwrite` **only if** at least one key will be replaced, `env rm`/`project rm --force` with active secrets |

   Surprises: (a) **one prompt reveals the whole environment** for `export`/`run`/`shell`/`inject` unless `-k` is given; the sheet says only "inject 12 secrets from myapp/prod". (b) `update`/`set` ask for the new value **before** the sheet, so a refused prompt discards what you typed (probe P5). (c) **Anyone able to run the binary can add keys without Touch ID** (they cannot read or replace). (d) `cp` prompts even though nothing is displayed. (e) `export` to a terminal prints every secret after one prompt. (f) Hidden commands `__inject-script` and `__clipboard-clear` exist; `__inject-script` is equivalent to `export -f shell` after one prompt.
3. **What `--tf` counts.** Code: for each secret, adds `TF_VAR_<lowercase(name)>` *in addition to* the normal name (`session.go:27-30`). Consequences: (a) it ignores `--prefix`; combined with `--prefix TF_VAR_ --lowercase` it collides and errors (`TestSessionMappingAndStatus`, `session_test.go:76-78`); (b) in `export -f tfvars|tfvars-json|dotenv` it writes `TF_VAR_x = ...` entries into a file, which real Terraform warns about as undeclared variables (P2, real terraform); (c) Terraform is case-sensitive, so `--tf` only helps when the Terraform variable is lowercase (verified with real terraform: `TF_VAR_PLAIN` does not set `plain`); an uppercase variable needs `--prefix TF_VAR_` without `--lowercase`; (d) in `shell`/`inject` names that are not shell identifiers (dots, dashes, leading digit) are skipped with a warning, but `run` passes them (see 4).
4. **README vs code for `run` names.** README `:152-153`: "shell and `run` names must match `^[A-Za-z_][A-Za-z0-9_]*$`" and invalid results "are skipped with a warning". Code: `run`'s validity function is `(prefix == "" && !lower) || shellIdent.MatchString(name)` (`secrets.go:527-529`), so with no `--prefix`/`--lowercase` **every** name passes, including `a.b`, `my-key`, `1x` (P1 shows them in the exec environment with no warning). This is arguably useful (`TF_VAR_my-dash` works in real Terraform, P) but contradicts the README. *Owner decides which is right.*
5. **Plaintext on disk (README `:351-352` vs reality).** README lists names, timestamps and history as plaintext and the 3-char hint. It does not list: the **ciphertext length** (value length + 29, V from the DB), the `meta` table (`key_id`, `key_check`, current context), and soft-deleted rows' names and timestamps. Files you create with `export > file`, `.tfvars` and `.env` imports (the source file stays) are plaintext by design (README `:223-224` covers tfvars only).
6. **`inject`/`eject` semantics vs README `:111-117`.** README says eject will "remove those variables". Code and test (`TestInjectScriptSafeAndRefused`: `OLD=stale; MAC_SECRETS_INJECTED=OLD`) treat pre-existing *injected-list* names as removable, and `eject` unsets without restoring. A secret that shares a name with an existing variable (`EDITOR`, `PATH`, `HOME`) replaces it on inject and **removes it** on eject (V). The reserved-name check covers only `MAC_SECRETS_*` (`session.go:101`). `eject` also does nothing for variables loaded by `shell` (no `MAC_SECRETS_INJECTED`), and says "Nothing injected" (`session.go:207-208`).
7. **Flag position.** README `:97` shows `mac-secrets -p myapp -e dev shell` (flags first) and says "use `-p` and `-e`" for `inject` too (`:119-120`). With the hook, `mac-secrets -p myapp -e dev inject` is not recognised (the function only matches `$1 = inject`, `session.go:189-190`) and errors; `mac-secrets inject -p myapp -e dev` works (V ran the first form).
8. **REQ-9 "metadata kept" vs `env rm`/`project rm`.** Soft-deleted rows are hard-deleted when their environment or project is removed (cascade); only events remain (README `:362-373` is silent). Removing an environment with only soft-deleted secrets needs no `--force` and no prompt.
9. **REQ-8 hint rule.** Hints are stored by default for every value of 8+ characters, including generated ones and imported ones. For an 8-digit numeric PIN, 3 digits are public (P7). README `:349-350` says to use `--no-hint` for "short or human-chosen" secrets, but the 8-character floor is exactly where the leak is proportionally largest. *Owner decides the threshold and whether generated values get hints.*
10. **REQ-9 audit semantics.** Reveals are logged *after* decryption and a failed write is only a warning on the real stderr (`vault.go:441-445`, bypassing `App.Stderr`): the secret is still returned (P6). Refused or failed prompts leave no trace. README `:12-14` says every reveal is written to the log. *Owner decides fail-open or fail-closed.*
11. **README tagline vs trade-offs.** README `:8-10` ("Touch ID or password protects secrets") and the `--help` text ("every command that reveals a value asks for Touch ID") are accurate for mac-secrets itself, but `:338-343` states the real protection against other code running as the user is the Keychain "allow access" dialog. The two statements should sit together.
12. **REQ-14 "closing that session removes them".** True for `shell` (process exit) and for a closed terminal. For `inject` the variables stay in the current shell and in every process it starts until `eject` (REQ wording "close that session" is satisfied only if the terminal is closed).
13. **REQ-15** requires a README statement of what was and was not verified by hand; none exists (Section 5, H1).
14. **`--version`** flag exists (`root.go:31`) while REQ-1 and `test.sh:68-69` say `version` is not a command. The command is absent (V); the flag is a harmless extension. *Owner may want it gone for strict parity.*

---

## 5. Gaps and recommendations (ranked)

### High

**H1. The hardware-dependent core has never been observed, and the README does not say so.** (REQ-4, 5, 11, 14, 15)
- *Failure scenario:* `evaluatePolicy` from a bare, ad-hoc-signed CLI (`codesign -dv` shows `Identifier=a.out`, `Signature=adhoc`, V) could behave differently from the expectation in some contexts (tmux, ssh, IDE terminal -> `LAErrorNotInteractive` -> every reveal fails closed), or the clipboard helper could fail to clear. Today there is no record either way. All three of `auth`, `clipboard` and `cmd` have 0% coverage.
- *Missing check:* a recorded manual run of Section 6; the REQ-15 README statement.
- *Smallest fix:* run Section 6 once, then add a short "Verified by hand / not verified" section to the README listing M1-M9 results.

### Medium

**M1. Simultaneous first open of a new database fails.** (REQ-16) `migrate` reads `PRAGMA user_version` before starting a transaction (`migrations.go:69-76`); a second process then runs migration 1 again (`table meta already exists`), or hits `SQLITE_BUSY` despite `busy_timeout` (likely the WAL switch / read-to-write upgrade; I). V: 20/120, 28/80, 8/40 failing invocations in three runs; existing DB 0/60. Realistic trigger: two terminals at first use, or shell completion racing a command. No data is lost; a retry works.
*Smallest fix:* in `migrate`, begin the transaction first and re-read `user_version` inside it (the DSN already makes transactions `IMMEDIATE`), and retry `Open` a few times on `SQLITE_BUSY`; add a test that opens one fresh path from N goroutines/processes.

**M2. Reveal audit is fail-open.** (REQ-9, README `:12-14`) `vault.go:441-445` returns plaintext even when the audit insert fails (P6). Scenario: disk full or a locked DB past the 5 s timeout -> secrets revealed with no record, and only a stderr warning that also bypasses `App.Stderr`. *Decision needed.* *Smallest fix (if fail-closed):* write the `secret.reveal` events before returning the values and return the error; otherwise document the behaviour and route the warning through the app's stderr.

**M3. `inject`/`eject` clobber and then delete pre-existing variables.** (REQ-14) V ran with the real hook text: `EDITOR=vim` -> `inject` -> `EDITOR=<secret>` -> `eject` -> `EDITOR` unset (zsh 5.9 and bash 3.2). A secret named `PATH`, `HOME`, `IFS`, `PROMPT_COMMAND` or `BASH_ENV` (for example from importing an untrusted `.env`) has the same effect or worse; the reserved list is only `MAC_SECRETS_*` (`session.go:101`). *Smallest fix:* refuse a small deny-list of names in `sessionSecrets` for `shell` and `inject` (`PATH HOME SHELL IFS PWD OLDPWD PROMPT_COMMAND BASH_ENV ENV LD_* DYLD_*`), and have the injected script save the previous value (for example into `_MAC_SECRETS_PREV_<name>`) so `eject` restores it. Add a hook test with a pre-existing variable.

**M4. REQ-1 deviations.** Missing trailing period on the key-rule error (`secrets.go:75`, `root.go:68-74`) and prompting for the value before the existence check (`secrets.go:77-81`). *Smallest fix:* append `.` to that message (or add it in `FormatError`), change `cli_test.go:133` to an exact match, and for `add`/`update` call the existence check before `readValue`.

**M5. README/code mismatches on `run` names and `--tf` with tfvars.** (REQ-13, README `:149-157`) *Smallest fix:* choose: make `run` always validate (then `TF_VAR_my-dash` and similar are skipped), or change the README to say `run` passes any name unless a prefix/lowercase flag is used; and make `--tf` an error (or a no-op with a warning) for `-f tfvars|tfvars-json`. Add one test for each.

**M6. Hints leak a large fraction of short generated values.** (REQ-8) `add -g -c numeric -l 8` stores `888…`-style hints (P7); `MinHintSource = 8` (`crypto.go:81`). *Smallest fix (decision):* do not store a hint when the value was generated (`valueCmd` knows `generated`), or raise `MinHintSource` to 12-16; document in README `:345-350`.

### Low (5)

**L1. Clipboard edge cases.** (REQ-11, HW) (a) Marker types are added after the string, in separate calls (`.m:11-13`): declare all three types in one `declareTypes`/`writeObjects`. (b) If `LaunchClipboardClear` fails after the copy, the command errors (`secrets.go:192-194`) but the secret stays on the clipboard with no clear scheduled: clear immediately on that error. (c) The helper uses `time.Sleep`; on macOS the Go monotonic clock does not advance while the Mac sleeps (I), so a lid-close right after `cp` delays clearing until the machine has been awake for the full delay.

**L2. Non-UTF-8 and NUL values.** Stored byte for byte (ks parity), but `run`/`shell` fail with `invalid argument` after the prompt (`syscall.Exec` rejects NUL, V), `cp` fails for invalid UTF-8 (`.m:7-8`), `export -f shell` writes a raw NUL (P8), and json/tfvars exports replace invalid UTF-8 with U+FFFD silently (`tfvars.go:3-4`, `tfvars_test.go:182`; `encoding/json` does the same for `-f json`, I). *Fix:* warn on `add` for such values, or document.

**L3. Hook ergonomics.** Flags before `inject`/`eject` are not recognised (V); `eject` ignores `shell`-loaded variables. *Fix:* make the hook scan the arguments for `inject`/`eject` (skipping global `-p/-e/--db` pairs), or state "put flags after `inject`" in README `:119`.

**L4. Test gaps worth closing.** `--db` flag precedence; `show` on a TTY appends exactly one newline (probe P4 passes, no repo test); an executed `export -f shell` sourced by `sh` (only the inject script is executed); concurrent `Open` of a new path (M1); the `cp`-refused clipboard path at CLI level (probe P3 only); `update`/`rm`/`rename` refusal through the CLI.

**L5. Rebuilds change code identity.** The binary is ad-hoc signed (`Identifier=a.out`), so each rebuild/`go install` with different bytes needs a fresh Keychain "allow access" decision (README `:341-343`). `make build`/`install` have no signing step. *Fix:* document, or sign with a stable self-signed local identity so the ACL survives rebuilds. (Note: I rebuilt `bin/mac-secrets`, which is git-ignored.)

---

## 6. Manual verification checklist

Run once by hand in a normal Terminal (not ssh), on this Mac. It uses a temp database and a throwaway Keychain service, never your real data.
Costs: one clipboard overwrite, several Touch ID prompts, a few Keychain dialogs.

### Setup

```sh
cd mac-secrets                            # your checkout
make build
export PATH="$PWD/bin:$PATH"             # so `mac-secrets` and the hook's `command mac-secrets` resolve to this build
export MAC_SECRETS_DB="$(mktemp -d)/secrets.db"
export MAC_SECRETS_KEYCHAIN_SERVICE=mac-secrets-manual-check
mac-secrets status
# EXPECT: Database: .../secrets.db; Master key: not created yet; Authentication: Touch ID, with password fallback
```

### M1 Adding never prompts; Keychain item is created

```sh
printf %s 'sk-live-0123456789' | mac-secrets add API_KEY      # EXPECT: no sheet, no Keychain dialog
printf %s 'postgres://u:p@h/db' | mac-secrets add DATABASE_URL # EXPECT: no sheet, no dialog on the second add (same binary reads its own item)
mac-secrets ls --long                                            # EXPECT: hints "sk-" and "pos", no sheet
security find-generic-password -s "$MAC_SECRETS_KEYCHAIN_SERVICE"
# EXPECT: keychain login.keychain-db, label "mac-secrets master key", acct master-key-<32 hex>; no dialog (attributes only)
```

### M2 `show` (Touch ID, cancel, password fallback)

```sh
mac-secrets show API_KEY
# EXPECT: ONE system sheet: reveal secret "API_KEY" from default/default. Touch ID -> prints sk-live-0123456789.
mac-secrets show API_KEY
# Press Cancel. EXPECT: "Authentication canceled: ..." on stderr, exit status 1 (check: echo $?), NO value printed.
mac-secrets show API_KEY
# Click "Use Password...", enter your account password. EXPECT: value printed.
mac-secrets history API_KEY
# EXPECT: secret.add, then two secret.reveal rows (detail "show"); the canceled attempt is NOT listed.
```

### M3 Exactly one sheet per command (and none where promised)

```sh
# EXPECT NO SHEET  (API_KEY stays untouched; SCRATCH is the key we change below)
mac-secrets ls; mac-secrets history; mac-secrets status; mac-secrets generate -l 8; mac-secrets hook zsh >/dev/null
printf %s 'new-value-123' | mac-secrets add NEWKEY
printf %s 'scratch-value-1' | mac-secrets add SCRATCH
printf 'A_NEW=1\n' | mac-secrets import
printf 'API_KEY=zzz\n' | mac-secrets import --dry-run --overwrite
printf 'API_KEY=zzz\n' | mac-secrets import        # EXPECT: error "Import aborted, existing keys would be overwritten: API_KEY", no sheet
mac-secrets project add tmp -E e1

# EXPECT ONE SHEET EACH, with this reason text
mac-secrets show API_KEY                                    # reveal secret "API_KEY" from default/default
mac-secrets export > /dev/null                              # export 5 secrets from default/default
mac-secrets run -k API_KEY -- sh -c 'echo ${#API_KEY}'      # inject secret "API_KEY" from default/default; prints 18
printf %s 'newer-value-123' | mac-secrets update SCRATCH    # update secret "SCRATCH" in default/default
printf %s 'newest-value-123' | mac-secrets set SCRATCH      # same prompt as update
printf 'SCRATCH=zzz\n' | mac-secrets import --overwrite     # overwrite 1 secret in default/default
mac-secrets rename NEWKEY RENAMED                           # rename secret "NEWKEY" to "RENAMED" in default/default
mac-secrets rm RENAMED A_NEW                                # remove 2 secrets from default/default  (ONE sheet for two keys)
printf %s 'abcdefgh1' | mac-secrets -p tmp/e1 add K         # no sheet
mac-secrets project rm tmp                                  # EXPECT: error needing --force, NO sheet
mac-secrets project rm tmp --force                          # remove project tmp and its 1 secrets
```

Refusal check (keys left: API_KEY, DATABASE_URL, SCRATCH): run each of
`printf %s 'x-value-12345' | mac-secrets update SCRATCH`, `printf 'SCRATCH=q\n' | mac-secrets import --overwrite` and
`mac-secrets rm SCRATCH`, and press **Cancel** on the sheet. EXPECT exit 1 each time, `mac-secrets ls --long` shows `SCRATCH` with an
unchanged `UPDATED` time, and `mac-secrets history SCRATCH` lists no update/remove rows after the earlier successful ones.

### M4 Secrets are not on disk after `show`/`run`

```sh
grep -rl 'sk-live-0123456789' "$(dirname "$MAC_SECRETS_DB")" ~/.zsh_sessions ~/.zsh_history 2>/dev/null
# EXPECT: no output (the value only ever travelled through stdin of printf, never the database in clear)
```

### M5 Clipboard: copy, conceal, clear

```sh
printf 'canary-before' | pbcopy
mac-secrets cp API_KEY --clear-after 15s       # EXPECT: ONE sheet (copy secret ...); stderr: Copied "API_KEY" to the clipboard; clearing in 15s
pbpaste | wc -c                                 # EXPECT: 18
osascript -l JavaScript -e 'ObjC.import("AppKit"); JSON.stringify(ObjC.deepUnwrap($.NSPasteboard.generalPasteboard.types))'
# EXPECT: list includes "org.nspasteboard.ConcealedType" and "org.nspasteboard.TransientType" next to the string type
ps -axo pid,command | grep '[_]_clipboard-clear'
# EXPECT: one line "... mac-secrets __clipboard-clear --change-count <N> --after 15s" and NO secret text in it
sleep 17; pbpaste | wc -c                       # EXPECT: 0 (cleared)

mac-secrets cp API_KEY --clear-after 15s        # sheet
printf 'user-copied-later' | pbcopy
sleep 17; pbpaste                               # EXPECT: user-copied-later (helper must NOT clear a newer copy)

mac-secrets cp API_KEY --clear-after 30s        # sheet; now CLOSE this terminal window at once, open a new one
# in the new terminal after 35 s:  pbpaste | wc -c    # EXPECT: 0  (helper survived the terminal)

MAC_SECRETS_CLIP_TIME=0 mac-secrets cp API_KEY; sleep 50; pbpaste | wc -c     # EXPECT: 18 (clearing disabled)
```
If you use a clipboard manager (Maccy, Raycast, Alfred, Paste), confirm the copied value does **not** appear in its history.
Finally `pbcopy </dev/null`.

### M6 `shell` session

```sh
mac-secrets shell
# EXPECT: ONE sheet "load N secrets from default/default into a shell"; stderr: Loaded N secrets ... Type exit
echo "$MAC_SECRETS_SESSION"; printenv API_KEY | wc -c     # EXPECT: default/default ; 19 (value + newline)
exit
printenv API_KEY | wc -c                                    # EXPECT: 0 in the parent shell
```

### M7 `inject` / `eject` (use a throwaway subshell so your own shell is untouched)

```sh
zsh -f
eval "$(mac-secrets hook zsh)"             # for bash: bash --norc, then eval "$(mac-secrets hook bash)"
mac-secrets inject --tf                    # EXPECT: ONE sheet "inject N secrets from default/default into this shell"
printenv | grep -E '^(API_KEY|DATABASE_URL|TF_VAR_api_key|TF_VAR_database_url|MAC_SECRETS_(SESSION|INJECTED))='
mac-secrets status                         # EXPECT: Session: default/default (N injected)
mac-secrets eject                          # EXPECT: Ejected N secrets
printenv | grep -cE '^(API_KEY|DATABASE_URL|TF_VAR_|MAC_SECRETS_(SESSION|INJECTED))'   # EXPECT: 0

# known gap M3: pre-existing variables are not restored
printf %s 'not-an-editor-123' | mac-secrets add EDITOR
export EDITOR=vim; mac-secrets inject; echo "$EDITOR"; mac-secrets eject; echo "${EDITOR-<unset>}"
# TODAY: prints not-an-editor-123 then <unset>  (vim is lost). After the M3 fix: vim.

# known gap L3: flag position
mac-secrets -p default -e default inject   # TODAY: error "A program cannot change its parent shell ..."
mac-secrets inject -p default -e default   # EXPECT: works, one sheet
exit                                       # leave the throwaway shell
```

Terraform end to end (optional): put a `variable "api_key" {}` in an empty directory, then
`printf %s 'x' | mac-secrets add api_key; mac-secrets run --tf -- terraform plan` must report the value set (one sheet).

### M8 Keychain ACL claims (README `:338-343`)

```sh
security find-generic-password -s "$MAC_SECRETS_KEYCHAIN_SERVICE" -w
# EXPECT: a macOS dialog asking whether `security` may use the item. Click DENY (or Cancel). If the base64 key prints with
# no dialog, the README claim is false: report it.
make build VERSION=manual-check            # different -ldflags => different bytes => different code identity
mac-secrets show API_KEY
# EXPECT: Touch ID sheet, then a Keychain "allow access" dialog for the NEW binary. Deny -> error starting "keychain read:", nothing printed.
# (Allow it, or rebuild with plain `make build`, before continuing.)
```

### M9 Cleanup (run even if something failed)

```sh
unset -f mac-secrets 2>/dev/null
while security delete-generic-password -s "$MAC_SECRETS_KEYCHAIN_SERVICE" >/dev/null 2>&1; do :; done
rm -rf "$(dirname "$MAC_SECRETS_DB")"
security find-generic-password -s "$MAC_SECRETS_KEYCHAIN_SERVICE"    # EXPECT: "could not be found"
unset MAC_SECRETS_DB MAC_SECRETS_KEYCHAIN_SERVICE
pbcopy </dev/null
```

---

## Appendix A: commands I ran and results

`SCR` = `/private/tmp/claude-501/-Volumes-Dev-projects-go-mac-secrets/10719d6e-833e-4cba-915d-3247f7d59a72/scratchpad`.
Every `bin/mac-secrets` run had `MAC_SECRETS_DB` pointing into `$SCR` and `MAC_SECRETS_KEYCHAIN_SERVICE=mac-secrets-analysis`.
I never ran `show`, `cp`, `export`, `run`, `shell`, `__inject-script`, `update`, `set` on an existing key, `rm`, `rename`,
`import --overwrite`, `env rm` or `project rm`, and never set `MAC_SECRETS_KEYCHAIN_TEST`.

**Build and tests (in the repo)**

| Command | Result |
|---|---|
| `go version` | `go1.27.4 darwin/arm64` |
| `go build ./...` | ok |
| `go vet ./...` | no output (clean) |
| `gofmt -l .` | no output (clean) |
| `go test -count=1 ./...` | all packages `ok` (cli, crypto, dotenv, keychain, store, tfvars, vault); auth/clipboard/cmd have no tests |
| `go test -count=1 -race ./...` | all `ok` |
| `go test -count=1 -cover ./...` | cli 80.4%, crypto 90.3%, dotenv 96.0%, keychain 35.6%, store 77.7%, tfvars 86.0%, vault 78.9% |
| `go test -count=1 -v -run 'TestShellHooks\|TestMutationAuthentication' ./internal/cli ./internal/vault` | `TestShellHooks/zsh` and `/bash` PASS (not skipped); 6 mutation subtests + `empty_removals` PASS |
| `go test -v -run '...TestSystemKeychain...' ./internal/keychain` | `TestSystemKeychain` SKIP (opt-in), `TestMemory` PASS |
| `HOME=<fake dir> go test ./...` (with `GOCACHE`/`GOMODCACHE`/`GOPATH` kept real) | all `ok`; `find <fake HOME> -iname '*mac-secrets*' -o -name '*.db'` -> 0 files (only Go telemetry files were created) |
| `make build` | built `bin/mac-secrets` (git-ignored); `codesign -dv`: `Signature=adhoc`, `Identifier=a.out` |
| `git remote -v` / `git log --oneline` | no remote; 11 commits on `main` |

**Real binary (temp DB, throwaway Keychain service)**

| Command | Result |
|---|---|
| `help`; `version`; `--version` | help lists commands; `version` -> `Unknown command "version"`, exit 1; `--version` -> `mac-secrets version 541041f` |
| `status` (fresh) | `Saved context: default/default`, `Master key: not created yet`, `Authentication: Touch ID, with password fallback` |
| `add API_KEY sk-live-0123456789`; `add PIN 1234`; `printf 'from stdin\n' \| add STDIN_K`; `add GEN -g -c hex -l 32` | all `Added`, exit 0, no sheet; GEN = 64 chars |
| `add API_KEY other`; `add "bad key" x` | `Secret "API_KEY" in default/default: already exists.`; `Specify a key of letters, digits, dots, dashes and underscores` (**no period**), exit 1 |
| `update missing x`; `show missing`; `cp missing` | `Secret "missing" in default/default: not found.`, exit 1, no sheet |
| `ls --long`; `ls \| cat`; `history` | hints `sk-`, `f8e`, `fro`, none for `PIN`; piped names only; events listed |
| `project add myapp -E dev -E staging -E prod`; `use myapp dev`; adds with `-e prod`, `MAC_SECRETS_ENV=staging` | keys land in the expected envs; `-p myapp ls` -> "several environments" error; `MAC_SECRETS_PROJECT=myapp/staging` beats saved context; `-e dev` beats `MAC_SECRETS_ENV=prod` |
| `import --dry-run`, `import`, `import` again, `import --skip-existing` (CRLF + BOM `sample.env`) | would add 5; imported 5 new; abort listing all 5 keys; `Imported 0 new, updated 0, skipped 5`; no sheet |
| `import sample.tfvars` / `--skip-invalid` | error `value is number, want a string` / `Imported 2 new, updated 0, skipped 1` |
| `generate -l 12 -c numeric`; `generate -c nope` | 12 digits (no newline when piped); `Unknown charset "nope" ...` exit 1 |
| `inject --tf`; `eject`; `-p myapp -e dev inject`; `hook fish`; `hook zsh` | hook-less errors (all three); fish rejected; zsh function printed |
| 12 parallel `ls` on a fresh DB x10 / 2 parallel x40 / 2 parallel x20 | 20/120, 28/80, 8/40 invocations failed (`migration 1: table meta already exists`, `database is locked (5)`) |
| 12 parallel `ls` on an existing DB x5 | 0/60 failed |
| 8 parallel `add K<i>` on a pre-initialised DB | all exit 0; Keychain items for the service went 1 -> 2 (exactly one new key) |
| `script -q /dev/null ... add API_KEY` (pty) | printed `Value for "API_KEY":` **before** the "already exists" error |
| pty `ls`, pty `generate` | table with hints on a TTY; trailing newline only on a TTY |
| `--db $SCR/flagdb.db ls` with `MAC_SECRETS_DB=$SCR/envdb.db` | only `flagdb.db` created |
| `sqlite3` on a copy of the temp DB; `grep -a` for the 5 stored values; `stat` | no plaintext hits; hints and ciphertext lengths (len+29) visible; DB 0600, new dirs 0700 |
| `security find-generic-password -s mac-secrets-analysis` (no `-w`) | login keychain, label `mac-secrets master key`, acct `master-key-<hex>` |
| `HOME=/tmp/fakehome-xyz go run` (prints `os.UserConfigDir()`) | `/tmp/fakehome-xyz/Library/Application Support` |
| `hook zsh`/`hook bash` + stub `mac-secrets` on `PATH`, `zsh -f -c` / `bash --norc --noprofile -c` | `EDITOR=vim` -> inject -> secret value -> eject -> `<unset>`; `API_KEY`, session vars unset; hook locals not leaked |
| `osascript -l JavaScript -e '... NSPasteboard ... types'` (read-only) | `["public.utf8-plain-text","NSStringPboardType"]` |

**Throwaway probes (a copy of the repo at `$SCR/repocopy`, not in the repo)**

| Probe | Result |
|---|---|
| P1 `run` names `my-key`, `a.b`, `1x` | passed to exec with no warning; with `--lowercase` skipped with warnings |
| P2 `export -f tfvars --tf` / `-f dotenv --tf` | both include `TF_VAR_db_password`; real `terraform apply` warns `Value for undeclared variable` for it |
| P3 `cp` with refused auth | clipboard unchanged, 0 clears scheduled |
| P4 `show` on TTY | value + exactly one `\n` |
| P5 `update` on TTY | order `[prompt-value, auth]`; for a missing key `[prompt-value]` then not-found |
| P6 audit trigger blocking `secret.reveal` | `show` printed the value, stderr warning, no reveal row |
| P7 `add -g -c numeric -l 8` | hint stored (`888…`) |
| P8 NUL byte value | stored and shown byte for byte; `export -f shell` emits a raw NUL; `syscall.Exec` with a NUL env value returns `invalid argument` |
| P9 fresh DB while open | `x.db`, `x.db-wal`, `x.db-shm` all `-rw-------` |
| Real `terraform` (installed) on a `tfvars.Format` file | `${var.x}`, `%{if}`, quotes, newline, tab, `café` read back exactly; `TF_VAR_my-dash` env var works; `TF_VAR_PLAIN` does not satisfy `plain` |

None of my roughly 25 real-Keychain operations (creates, plus reads by the same binary on every second and later `add`, including the 8 parallel ones) blocked on a macOS dialog, which suggests the creating binary reads its own item silently (I: absence of a hang, not an observed screen).

**Cleanup:** `security delete-generic-password -s mac-secrets-analysis` ran 2 times (one per database I created); afterwards
`security find-generic-password -s mac-secrets-analysis` -> "could not be found" and a keychain dump count of 0. Only `docs/ANALYSIS.md` was changed in the repo
(`bin/mac-secrets` was rebuilt; it is git-ignored).
