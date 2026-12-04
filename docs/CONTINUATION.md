# Continuation Guide — Performance, Codebase Reduction, Property Tests & Formal Invariants

> **Branch:** `t3/speed-up-codebase`
> **Checkpoint status:** Green (`go vet ./...`, `go test -count=1 ./internal/...` all 12 packages pass, `cd ui && npm test` 60/60 pass, embedded `internal/web/dist` and `internal/oneshot/page` rebuilt).
> **How to resume:** Point the next session at this file (`docs/CONTINUATION.md`) and tell it to execute **Remaining Work** below. Do **not** re-run git-history mining, performance discovery, codebase-deletion auditing, or invariant discovery—all findings are preserved here.

---

## 1. Original 4 Goals & Checkpoint Status

| Goal | Status | Summary |
|---|---|---|
| **1. Make this 100x faster** | **Mostly done** (core + UI + CLI/web wiring complete; final end-to-end benchmarks pending) | Measured **41×** on 10k `ImportSkipKeys` (**319×** at 100k), **54×** on active-grant lookup under 10k revoked rows, **12.7×** on batched `UnlockStatuses` (in-memory; larger with macOS Keychain), **6.8×** on batched named lookups, **5.5×** on `ListAllEnvs`, **11.7×** less memory on metadata-only `ListSecrets`, O(N) memoized `SecretsView`, and lazy-loaded secondary UI views (admin entry JS 666 KB → 320 KB, ~46 KB initial-load drop). All security constraints preserved (210k PBKDF2, `secure_delete`, Touch ID gates, fail-closed audit). |
| **2. Delete half the codebase without breaking anything** | **Deduplication done; structural ceiling documented** | All 4 duplicated Go CLI/web adapter blocks unified (`oneshot.PrepareSharePayload` + `internal/transfer/{export,import,receive}.go`), unused `TagIcon` deleted, UI dialogs/expiry unified, `styles.css` cut 2,194 → 2,125 (−69 lines, verified 0 computed-style diffs in headless Chrome at 1280px & 700px). **Honest ceiling:** baseline production source was 18,614 lines with almost zero dead code; deleting 50% (9,307 lines) is impossible without deleting documented features (`REQUIREMENTS.md`, `ONE-SHOT-SHARING.md`, `mac-secrets.1`, `readme_test.go`). Current total production LOC is 19,418 (+804 net) because batch SQL, `Cipher`, monotonic ID counters, WAL checkpoints, and CE fixes added lines while keeping Wave 1 signatures backward-compatible. Next session can trim any now-unused wrappers. |
| **3. Turn every bug we've ever fixed into a property test** | **UI done (15 property tests); Go pending** | Full git history mined: **46 bugs on `HEAD`** (`BUG-01..BUG-46`) + 5 on divergent branches (`BUG-47..BUG-51`). UI property tests (`ui/tests/bugs.property.test.ts` + seeded PRNG/shrinking helper `ui/tests/helpers/prop.ts`) cover `BUG-35`, `BUG-39`, `BUG-45`, `BUG-46`, and import-plan invariants (all 60 UI tests pass across 10 seeds). **Next session:** implement Go property tests for `BUG-01..BUG-44` and `BUG-50`. |
| **4. Find all implicit invariants, formally prove them or find counterexamples** | **Audit done (73 invariants, 15 CEs); 13/15 CEs fixed in code; Wave 2A CE tests + final proof doc pending** | Audited all 7 subsystems (`INV-01..INV-73`) and reproduced **15 counterexamples (`CE-1..CE-15`)**. Fixed **CE-1, CE-2, CE-5, CE-6, CE-7, CE-9, CE-10, CE-11** with dedicated tests, and implemented code fixes for **CE-3, CE-4, CE-8, CE-12, CE-13** (Wave 2A was paused just before writing its dedicated CE tests). `CE-14` and `CE-15` are documented platform/spec boundaries. |

---

## 2. Completed Work Inventory

### 2.1 Go Core (`internal/crypto`, `internal/keychain`, `internal/store`, `internal/vault`)
- **Performance:**
  - `internal/crypto/crypto.go`: Added reusable `Cipher` (`NewCipher`, `Seal`, `Open`) + `Zero`.
  - `internal/store/migrations.go`: Migration 3 adds partial index `unlocks_active_env_idx ON unlocks(environment_id) WHERE revoked_at IS NULL`.
  - `internal/store/store.go`, `internal/store/unlocks.go`: Added `ListSecretMetas`, `GetActiveSecretsByNames`, `ActiveSecretMetasByNames`, `ListAllEnvs`, `ListAllEnvsByProject`, `ActiveGrantsByEnv`, `UnlockStates`, and transaction-scoped prepared statements for bulk writes.
  - `internal/vault/vault.go`, `internal/vault/unlock.go`: Replaced O(N×M) `SkipKeys` slice scan with O(1) map set, batched named lookups and O(1) set checks in `Import` & `RevealMany`, single `Cipher` per batch, added `vault.List` (metadata-only + stale-env check) and `vault.UnlockStatuses` (single Keychain + HKDF derivation per batch).
  - Benchmarks added in `internal/store/perf_bench_test.go` and `internal/vault/perf_bench_test.go`.
- **Counterexample fixes (all tested in `internal/store/hardening_test.go` and `internal/vault/hardening_test.go`):**
  - **CE-1 (`INV-31`)**: All grant revocations blank `mac = X''` alongside `revoked_at` and checkpoint WAL so `UPDATE unlocks SET revoked_at = NULL` fails MAC verification.
  - **CE-2 & CE-9 (`INV-5`, `INV-6`, `INV-22`)**: Monotonic `next_project_id` / `next_env_id` counters in `meta` prevent ID reuse; `checkEnv` and `DeleteProjectChecked` also check `created_at`.
  - **CE-5 (`INV-20`)**: Best-effort `PRAGMA wal_checkpoint(TRUNCATE)` (100ms busy cap) after removals, updates, renames, deletes, and revocations clears `-wal` ciphertext residue while DB remains open.
  - **CE-11 (`INV-7`)**: `keychain_darwin.go` `memset`s C buffer before `C.free`; master/unlock keys decoded without `string(raw)` and zeroed; `revealMany` wipes partial plaintext on error.

#### Measured Benchmarks (Apple M6, darwin/arm64)

| Benchmark | Before | After | Speedup |
|---|---:|---:|---:|
| `ImportSkipKeys` (10k skip keys, 10k entries) | 80.0 ms | 1.95 ms | **41×** (319× at 100k) |
| `ActiveGrantWithRevokedHistory` (10k revoked + 1 active) | 804 µs | 14.9 µs | **54×** |
| `UnlockStatuses` (20 timed envs, batch vs loop) | 736 µs | 57.8 µs | **12.7×** (larger w/ real Keychain) |
| `GetActiveSecretsByNames` vs per-name loop (500) | 3.01 ms | 0.44 ms | **6.8×** |
| `ListAllEnvs` vs per-project loop (101 projects, 501 envs) | 1.96 ms | 0.36 ms | **5.5×** |
| `ImportWrite` (1,000 secrets) | 17.2 ms | 5.26 ms | **3.3×** |
| `ListSecrets` (500 × 4 KiB) | 0.96 ms / 4.5 MB | 0.58 ms / 385 KB | **1.7× time / 11.7× less alloc** |
| `RevealMany/Named` (500 secrets, 4 envs; audit-bound ~5.5 ms) | 14.9 ms / 100k allocs | 6.2 ms / 20k allocs | **2.4×** (~13× pre-audit) |

### 2.2 One-Shot Sharing (`internal/oneshot`)
- **Counterexample fixes (tested in `internal/oneshot/counterexamples_test.go`):**
  - **CE-6 (`INV-44`)**: Expiry checks evaluate both monotonic and wall clocks (`Round(0)`), closing the macOS sleep loophole while staying backward-clock-safe.
  - **CE-7 (`INV-50`)**: Remote error/status strings stripped of control characters / ANSI escapes and bounded to 512 bytes.
  - **CE-10 (`INV-41`)**: Claim retries per-request `http.Client.Timeout` when caller `ctx.Err() == nil`, reusing identical `client_id` and proof; caller cancellation still aborts immediately.
  - **CE-11 (`INV-7`)**: Link-key and intermediate key buffers zeroed on both success and error paths in `crypto.go`.
- **Shared helper (`internal/oneshot/prepare.go`, `prepare_test.go`):**
  - `PrepareSharePayload(names, values, opt)` unifies validation, v1/v2 selection, size caps, title truncation, and plaintext zeroing.

### 2.3 CLI, Web, Transfer & Tfvars (`internal/cli`, `internal/web`, `internal/transfer`, `internal/tfvars`)
- **Wired optimizations & deduplication:**
  - `internal/web/api.go`: `GET /api/projects` uses `ListAllEnvsByProject` + `UnlockStatuses`; `GET /api/secrets` uses `vault.List`.
  - `internal/cli/secrets.go`, `internal/cli/projects.go`: Metadata-only listing wired in.
  - `internal/cli/share.go` & `internal/web/shares.go`: Switched to `oneshot.PrepareSharePayload`.
  - New shared `internal/transfer/{export,import,receive}.go`: Unifies import parse/prefix/strip, export name mapping/quoting, and receive save/rename/conflict classification across CLI and Web.
- **Counterexample code fixes implemented (Wave 2A — existing tests pass; dedicated new tests still needed in Step A below):**
  - **CE-3 & CE-12 (`INV-67`, `INV-69`)** (`internal/cli/session.go`): Expanded `deniedShellName` for zsh/bash special/readonly params + all `_mac_secrets_*` names; `writeInjectScript` publishes `MAC_SECRETS_INJECTED` before exporting so partial failures remain ejectable.
  - **CE-8 (`INV-68`)** (`internal/cli/session.go`): `_mac_secrets_save` / `_mac_secrets_restore` preserve whether preexisting shell variables were exported (`typeset -g +x` in zsh, `export -n` in bash).
  - **CE-4 (`INV-60`, `INV-61`)** (`internal/tfvars/tfvars.go`, `internal/transfer/export.go`, `internal/cli/secrets.go`, `internal/web/formats.go`): `tfvars.Format` and JSON/tfvars-json export reject invalid UTF-8 and non-NFC Unicode with key-only errors (never leaking values). (`internal/tfvars/tfvars_test.go` updated; CLI/web CE-4 tests still needed.)
  - **CE-13 (`INV-72`)** (`internal/web/api.go`): `Server.copy` immediately clears clipboard if scheduling delayed clear fails.

### 2.4 Frontend UI (`ui/**`, `internal/web/dist`, `internal/oneshot/page`)
- `SecretsView.tsx`: Single memoized O(N) pass for active count & latest timestamp.
- `App.tsx` + `vite.config.ts`: Lazy-loaded 5 secondary views with adblocker-safe `linksView-*.js` chunk naming.
- Deduplicated `PolicyDialog`/`UnlockDialog` in `Access.tsx`, extracted `ui/src/expiry.ts`, removed unused `TagIcon`, cut `styles.css` from 2,194 → 2,125 lines (0 computed-style diffs in Chrome at 1280px & 700px).
- Added 15 seeded property tests in `ui/tests/bugs.property.test.ts` + `ui/tests/helpers/prop.ts` (60/60 UI tests pass, 19/19 `test:oneshot`, `tsc -b` clean, embedded assets rebuilt).

---

## 3. Remaining Work (Exact Next-Session Plan)

### Step A — Finish Wave 2A Verification & Tests (small, fast)
1. Audit `internal/transfer/{export,import,receive}.go`, `internal/cli/session.go`, `internal/cli/secrets.go`, `internal/web/api.go`, `internal/web/formats.go` for any edge cases left by pausing Wave 2A mid-test-phase (especially verify JSON/tfvars-json CE-4 rejection in `internal/transfer/export.go`, `internal/cli/secrets.go`, and `internal/web/formats.go`).
2. Add dedicated unit/regression tests for:
   - **CE-3**: zsh `inject` with `path`, `status`, `UID`, `argv` skips protected names cleanly AND partial failure leaves `MAC_SECRETS_INJECTED` intact so `eject` cleans up.
   - **CE-8**: real `/bin/zsh` AND `/bin/bash` tests verifying a non-exported variable stays unexported after `inject` + `eject`, and an exported variable stays exported.
   - **CE-12**: `_mac_secrets_arg`, `_mac_secrets_val`, etc. are rejected by `deniedShellName`.
   - **CE-4**: CLI `export -f tfvars|tfvars-json|json` and web `POST /api/export` refuse non-NFC (`e\u0301`, `Å` U+212B) and invalid UTF-8 (`ab\xffcd`) without leaking values.
   - **CE-13**: Web `POST /api/copy` calls `ClearClipboard` when `LaunchClipboardClear` fails.
   - Direct unit tests for `internal/transfer`.
3. Optional LOC cleanup pass: check if any now-unused single-item wrappers from Wave 1 can be removed safely, and check if `Vault.Remove` / `Store.Lock` can use batched lookups.
4. Run `go test -race -count=1 ./internal/...` and `mandoc -Tlint docs/mac-secrets.1`.

### Step B — Go Property Test Suite for Every Historical Bug (`BUG-01..BUG-44`, `BUG-50`)
Create a small zero-dependency deterministic seeded PRNG helper (e.g., `internal/proptest` or package-local seeded generators + `testing/quick` / `testing.F`) and implement universally quantified property tests tagged with `BUG-XX (<commit>)`:

- **`internal/store/bugs_property_test.go`**:
  - `BUG-02` (`ed8833a`): Delete/recreate/mutate interleavings never mutate a replacement env.
  - `BUG-03` (`ed8833a`): Generated DB paths with `?`, `#`, `%` open the exact file with required pragmas.
  - `BUG-04` (`ed8833a`): Generated initial file modes & subsets of db/wal/shm are tightened to `0600` on open.
  - `BUG-10` (`aef5ad7`): Concurrent first-open schedules observe one complete schema/bootstrap without clobbering saved context.
  - `BUG-19` (`a4e1e9d`): `secure_delete` is always enabled on open; removed/updated bytes are scrubbed.
- **`internal/vault/bugs_property_test.go`**:
  - `BUG-01` (`ed8833a`): Concurrent first-use initializations elect exactly one master key ID/check pair; losers clean up their Keychain entries.
  - `BUG-11` (`aef5ad7`): For any requested secret set and failed audit insertion, zero plaintext is returned and no partial reveal batch commits.
  - `BUG-18` (`d72cd4b`): Generated secrets through CLI/vault/web always store empty hints; typed/imported retain hint policy.
  - `BUG-22` (`66fe1bb`): Under any timed-unlock state, `RevealForced` (sharing) always requires fresh auth and reveals nothing on denial.
  - `BUG-32` (`fae6fe8`): Multi-secret bundle save commits all items atomically or leaves every destination unchanged on any failure/auth denial.
- **`internal/dotenv/bugs_property_test.go`**:
  - `BUG-07` (`ed8833a`): Generated values with shell metacharacters (`$()`, `` ` ``, `\`, quotes, newlines) cause zero shell expansion/execution and round-trip `Parse(Format(m)) == m`.
  - `BUG-39` (`fae6fe8`): Invalid UTF-8 and NUL-containing values are classified as binary and excluded from dotenv.
- **`internal/cli/bugs_property_test.go`**:
  - `BUG-05` (`ed8833a`): Flag/env selection precedence (`-p proj/env` never overridden by env vars).
  - `BUG-06` (`ed8833a`): `mergeEnvironment` replaces inherited duplicates so every injected key appears once with the secret value.
  - `BUG-08` (`ed8833a`): Injected writer failure at any offset propagates error on `show`/`export`/`generate`/`ls`.
  - `BUG-09` (`ed8833a`): Add/remove/re-add histories emit each historical name once in short `ls --all`, active only in `ls`.
  - `BUG-12` (`aef5ad7`): Arbitrary initial shell states + inject/reinject/eject sequences restore exact original values & unset states.
  - `BUG-13` (`aef5ad7`): Deny-listed shell/control names remain unchanged and excluded across all injection sequences.
  - `BUG-14` (`aef5ad7`): Invalid keys & known add/update conflicts fail before reading value input.
  - `BUG-15` (`aef5ad7`): `--tf` + `tfvars`/`tfvars-json` always rejected; env formats retain mapping.
  - `BUG-16` (`aef5ad7`): Clipboard clear scheduling failure always triggers immediate clear and propagates error.
  - `BUG-17` (`aef5ad7`): Global flags placed before `inject`/`eject` route identically via shell hook and direct CLI.
  - `BUG-20` (`c54a5fa`): Documented commands/phrases remain consistent with CLI tree and README assertions.
  - `BUG-50` (`14a8827` divergent check): Dry-run import never mutates the store and reports/fails conflicts per HEAD contract.
- **`internal/oneshot/bugs_property_test.go`**:
  - `BUG-21` (`ca7b141`): Interleaved banner/diagnostic/error lines surface real cloudflared error & HTTP 429 rate-limit detection.
  - `BUG-23` (`66fe1bb`, `fae6fe8`): Generated URLs & DNS answer sets enforce HTTPS, reject any private/link-local/mapped IP (unless loopback opt-in), and refuse redirects.
  - `BUG-24` (`66fe1bb`): Claim/save/output/release/ack state machine only acks after delivery and releases on recoverable failure.
  - `BUG-25` (`66fe1bb`): Concurrent claim/expiry/cancel/release/ack interleavings allow at most one terminal winner, zero ciphertext on close, and strict lease ownership.
  - `BUG-26` (`66fe1bb`): Malformed requests & bad link proofs never decrement password attempts.
  - `BUG-27` (`66fe1bb`): Startup/cancel/tunnel-failure interleavings never expose a failed share and release resources once.
  - `BUG-28` (`66fe1bb`): Receive-start vs shutdown interleavings accept zero receives after drain and finish/cancel all in-flight receives.
  - `BUG-29` (`66fe1bb`): Boundary payload sizes around 1 MiB / 4 MiB / 500 secrets survive encoding layers or fail within bounds.
  - `BUG-30` (`66fe1bb`): Cloudflared child env contains only allow-listed variables and isolated config.
  - `BUG-33` & `BUG-43` (`fae6fe8`, `0ea5e8f`): Lost or truncated HTTP 200 claim responses retry with identical `client_id`/proof; oversized/canceled/HTTP errors do not.
  - `BUG-34` (`fae6fe8`): While a lease is active, other clients cannot decrement password attempts or alter lease/ciphertext.
  - `BUG-35` (`fae6fe8`): Lost ack after successful delivery preserves delivered result and reports closure uncertainty separately.
  - `BUG-36` (`fae6fe8`): Slow event/audit callbacks never block claim response completion.
  - `BUG-37` (`fae6fe8`): Release reports reusable iff share is actually still claimable (not expired/closed).
  - `BUG-38` (`fae6fe8`): ASCII control characters in secret names are rejected; valid Unicode names preserved.
  - `BUG-42` (`0ea5e8f`, supersedes `BUG-41`): Abrupt parent termination stops tunnel process group cleanly.
- **`internal/web/bugs_property_test.go`**:
  - `BUG-18` (`d72cd4b`): Web generated secrets store empty hints.
  - `BUG-31` (`66fe1bb`): Busy-vault wait is bounded, revalidates destination identity, and releases lease or returns recovery data on failure.
  - `BUG-32` (`fae6fe8`): Atomic bundle receive save over HTTP API.
  - `BUG-35` (`fae6fe8`): Web receive with lost ack preserves saved/delivered payload + `ack_unconfirmed`.
  - `BUG-40` (`fae6fe8`): Passive `GET /api/shares?poll=1` never extends idle timeout; active requests do.
  - `BUG-44` (`0ea5e8f`): Concurrent audit queue callback & shutdown interleavings never panic (send-on-closed) and drain accepted events in order.

*(Note: `BUG-45` & `BUG-46` are already covered by `ui/tests/bugs.property.test.ts` + Go `TestRecipientPageAvoidsBlockerPatterns`; `BUG-47..49, 51` originate from divergent non-HEAD branches.)*

### Step C — Final Formal Invariants & Proofs Summary + Final Verification
1. Produce a clean formal invariants catalog covering all **73 invariants (`INV-01..INV-73`)** with final post-fix verdicts:
   - **PROVEN (58 original + 13 newly fixed counterexamples → 71 proven/conditional-hardened)**:
     - Fixed in this branch: `CE-1` (`INV-31`), `CE-2` (`INV-5`, `INV-6`—note: cross-project ID-reuse transplant is now **PROVEN IMPOSSIBLE** via monotonic IDs; same-env historical ciphertext rollback remains documented as DB-snapshot threat model boundary unless per-version AAD is added), `CE-3` (`INV-67`), `CE-4` (`INV-60`, `INV-61`), `CE-5` (`INV-20`), `CE-6` (`INV-44`), `CE-7` (`INV-50`), `CE-8` (`INV-68`), `CE-9` (`INV-22`), `CE-10` (`INV-41`), `CE-11` (`INV-7`), `CE-12` (`INV-69`), `CE-13` (`INV-72`).
   - **Remaining documented platform/spec boundaries (2)**:
     - `CE-14` (`INV-63`): Browser `File.text()` decodes invalid UTF-8 to U+FFFD and DOM `<textarea>` normalizes CRLF → LF (browser Blob/DOM spec).
     - `CE-15` (`INV-54`): `open http://127.0.0.1:<port>/login?token=...` passes one-time login token in `open`'s argv (visible to local `ps` on multi-user macOS; Touch ID still gates reveals).
     - Plus `CE-12` bash 3.2 NUL-stripping inside `$(...)` (POSIX/macOS bash limitation) and `INV-52` (browser `ShareApp.tsx` doesn't call `release` if `openBlob` throws on malformed sender payload).
2. Run final verification suite:
   - `go vet ./...`
   - `go test -race -count=1 ./internal/...` (needs loopback enabled outside sandbox)
   - `go test -bench=. -benchmem ./internal/store ./internal/vault` (plus add a web `BenchmarkAPIProjects` benchmark!)
   - `cd ui && npm test && npm run test:oneshot && npm run build`
   - `make build` and `mandoc -Tlint docs/mac-secrets.1`
3. Remove `docs/CONTINUATION.md` (or keep it if the user prefers) before final PR/merge.
