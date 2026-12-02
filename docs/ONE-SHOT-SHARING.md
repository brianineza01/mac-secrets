# One-shot sharing

`mac-secrets share [key...]` or `mac-secrets share --all` (or **Share** in the
web UI) gives selected secrets or a whole environment its own
short-lived web server and its own Cloudflare quick tunnel. The link permits
one active recipient lease at a time. Acknowledgement or claim-grace expiry
permanently closes the server and tunnel. Creating a share always
requires fresh Touch ID / owner authentication, even on a timed-unlocked
environment. Secrets are limited to 1 MiB, notes to 500 Unicode characters,
expiry to 1s–24h, and the UI to 10 active shares by default.

Supply distinct keys in the desired order, or `--all` without keys to share
all secrets in the selected environment. Whole-environment shares sort keys
alphabetically and carry the project/environment as their encrypted title
(truncated to 200 Unicode characters with an ellipsis when necessary).
Empty environments fail before any authentication prompt. A share supports
at most 500 secrets, each at most 1 MiB, and at most 4 MiB of combined values.
Single-key shares retain the v1 payload format; multiple keys and whole
environments use v2 (including an environment containing only one secret).
`share --json` returns `{url, password, expires_at, count, names}`; `names`
follows the payload order.

`receive` preserves raw stdout bytes for a single secret. Bundles print
quoted dotenv `KEY=value` assignments in payload order, suitable for import.
Binary bundle values (invalid UTF-8 or containing NUL) require `--save`;
formatting and stdout failures release the claim. `receive --save` validates
all names and checks all conflicts before writing any values. The entire
bundle is saved in one transaction; overwrites prompt once before writing,
so canceled authentication leaves every original value untouched. Retry a
conflict with `--overwrite` to replace existing values and add missing ones,
or choose a different `-p`/`-e`. `--overwrite` requires `--save`. `--as` only
renames single-secret shares; using it on a bundle releases the claim and
returns an error. Successful bundle saves report the count, destination,
and saved names without printing values.

```
Mac                                              Cloudflare edge           Recipient
───                                              ───────────────           ─────────
Touch ID → read secret
seal: AES-256-GCM, key from K (+ password)
http.Server on 127.0.0.1:<free>   ── holds ciphertext + hashes of claim and link_auth
cloudflared tunnel --url http://127.0.0.1:<free>  (+ pipe watchdog bound to sender)
wait: /quicktunnel → hostname, /ready → 200,
      1.1.1.1 resolves it, GET https://<host>/<id>/ping → 204
print https://<words>.trycloudflare.com/<id>#<K>   (+ password)
                                                                           GET /<id>        page only
                                                                           GET /<id>/meta   password? expiry?
                                                                           click Reveal (never automatic)
            ◄──────────────── POST /<id>/claim {link_auth, claim, client_id} ──────────────────
check SHA-256(claim) → lease and send blob ───────────────────────────────────► decrypt in the browser / CLI
            ◄──────────────── POST /<id>/ack {link_auth, claim, lease} ────────────────────────────
shut down server, SIGTERM cloudflared's process group, audit "share.close delivered"
```

## Lifecycle

A successful `/claim` reserves one active lease for 30 seconds. The same
client ID can retry a lost claim response and obtain that lease's ciphertext;
a different recipient cannot claim or spend password attempts during it.
`/ack` closes the share permanently after display or a committed local save.
If no acknowledgement arrives before the grace period expires, it closes
permanently as `claimed`, including when the original TTL passed during the
lease. A failed local save before acknowledgement calls `/release`: this
reopens the share for another attempt while its original TTL remains. If the
TTL has passed, `/release` closes it as `expired` and returns 410: the web UI
keeps the decrypted data for manual recovery instead of claiming the link is
still usable, while `receive --save` reports the closure without printing
secret values to stdout.

| Ends because | Reason | Counts as shared |
|---|---|---|
| Recipient decrypted and acknowledged | `delivered` | yes |
| Claimed, no ack within 30s (lost response; a retry with the same client ID works meanwhile) | `claimed` | yes |
| Expiry (default 15m, max 24h, counted from when the link works) | `expired` | no |
| 5 wrong claims (`--attempts` 1–20, or the dialog's "Wrong passwords allowed") | `burned` | no |
| Ctrl-C, `DELETE /api/shares`, stopping the local `mac-secrets ui` process | `revoked` | no |
| cloudflared exits on its own | `failed` | no |

Once a share closes its server is gone, so reloading the link shows the
browser's or Cloudflare's own "can't reach" error page, not a mac-secrets page.

Loading the page or `/meta` never uses a share up, so chat-app link previews are
non-consuming. HTTP requests omit the fragment, so passive preview fetches
cannot produce a claim token.

While a share is live, `caffeinate -i -w <pid>` keeps the Mac from idle sleep.
Closing the lid stops delivery while the Mac sleeps. The share closes if
cloudflared exits (as `failed`) or its TTL expires; a transient sleep does
not guarantee immediate revocation. Closing a browser tab leaves active
shares running in the local `mac-secrets ui` process. Revoke them in the UI
or stop that process to close them.

## Encryption

```
pw    = PBKDF2-SHA256(normalize(password), "mac-secrets:oneshot-password:v1|" + id, 210 000)   (if any)
ikm   = K(32 random bytes, the #fragment) || pw
enc   = HKDF-SHA256(ikm, salt "mac-secrets:oneshot:v1", info "enc|"   + id)
claim = HKDF-SHA256(ikm, salt "mac-secrets:oneshot:v1", info "claim|" + id)
link_auth = HKDF-SHA256(K, salt "mac-secrets/oneshot/v1/link-auth", info id)
blob  = nonce || AES-256-GCM(enc, {"v":1,"name","value","note"}, aad "mac-secrets:oneshot:v1|" + id)
```

- The per-share HTTP handler retains `id`, `SHA-256(link_auth)`,
  `SHA-256(claim)` and `blob`. The sender's CLI or UI necessarily handles the
  key and password to display the link; neither is sent as plaintext to the
  per-share HTTP handler.
- `link_auth` depends on the fragment key alone. Someone without `#key`
  cannot even spend online password attempts. With the key, incorrect
  passwords spend attempts; the default fifth wrong password burns the share.
- Anyone with both `#key` and a verifier (a claim token or the ciphertext)
  can test password guesses offline. The generated password's approximately
  59 bits of entropy and 210,000 PBKDF2-SHA256 iterations protect against
  this; the online attempt limit does not prevent offline guessing.
- The password (`7KQM-4X29-PRT3`, ~59 bits) is meant to travel another way than
  the link (say it on a call, send it in a different app). `--no-password`
  skips it; then the link alone is enough.
- Go (`internal/oneshot/crypto.go`) and the browser (`ui/src/share/crypto.ts`)
  are checked against the same vectors: `go test ./internal/oneshot`,
  `npm run test:oneshot`.

## Who can see what

| | Cloudflare edge, passive | Cloudflare tampering with the page |
|---|---|---|
| Browser recipient | ciphertext and a single-use claim token | could replace JavaScript and read the fragment, password and plaintext |
| `mac-secrets receive <link>` | ciphertext and a single-use claim token | cannot replace local decryption code; can still deny delivery |

TLS ends at Cloudflare's edge; other passive network observers see TLS
metadata rather than the decrypted claim exchange. The tunnel serves the
recipient page. No
in-page check can defend against a page that has been altered. For high-value
secrets, have the recipient use `mac-secrets receive` (it also builds for Linux)
or **Receive a link** in their own web UI.

### Receiving in the web UI

`GET /api/session` includes `share_tunnel: "cloudflared" | "none"`, alongside
`csrf_token` and `clear_after`, so the UI can describe the selected transport.
`POST /api/receive/inspect {link}` reads `/meta` without claiming.
`POST /api/receive {link, password?, save?, project?, env?, name?, overwrite?}` claims and
decrypts with the same local Go `Receiver` as the CLI. No code from the
sender's tunnel runs. A disconnected request cancels an uncompleted claim;
post-claim save, acknowledgement and release use bounded cleanup contexts.
The target environment is checked before claiming and fetched again by name
immediately before saving, so deletion/recreation cannot redirect a save
through a stale database row ID.

Successful saves return
`{name, title?, note?, saved:true, project, env, count, saved_names}`. If the
acknowledgement response is lost, successful display and save responses still
return 200 with `ack_unconfirmed:true`: plaintext stays available for display,
and a committed save remains reported as saved. The sender closes on ack or
automatically at grace expiry. The CLI likewise reports success and prints a
closure-confirmation warning to stderr.

Display-only single-secret receives return
`{name, note?, saved:false, count:1, value?}` for UTF-8 without NUL, or
`{name, note?, saved:false, count:1, value_base64, binary:true}` for binary data.
Display-only bundles return
`{name, title?, note?, saved:false, count, secrets:[{name, value?} | {name, value_base64, binary:true}]}`.
Here `name` is the bundle title, or `"N secrets"` for an untitled bundle.
Empty UTF-8 values omit `value`, meaning an empty string. Saved responses
omit plaintext fields. `overwrite:true` requires `save:true` and skips
existing-name checks. Renaming a bundle through `name` is rejected after
claim and releases the link, including for a one-item whole-environment
share.

If saving fails after claim and release succeeds, an error with
`code:"save_failed_released"` reports that the link remains usable: 409 for a
name collision, 404 for a missing environment, 400 for invalid names or
bundle renaming, or 500 for another save failure. A 409 collision response
includes `conflicts:["KEY", ...]` listing every conflicting name, and no
values are written. No plaintext is returned in these errors. Only when
release fails does a 200 response carry `saved:false`, `save_error`, and
recoverable single-value or bundle `secrets` fields with the same binary
encoding, so no secret is lost.
An explicit single-name collision detected before claim returns 409 with
`code:"conflict"` and `conflicts:["KEY"]`.
Receive errors retain `error` and include `code`, `burned`, and
`attempts_left` when applicable. Wrong passwords return 422 with
`code:"wrong_password"`; exhausted attempts return 410 with `code:"burned"`;
another recipient's claim returns 409 with `code:"claimed"`; unavailable
shares return 410 (`gone`) or a 502 transport error once unreachable.
Malformed links return 400 (`invalid_link`), decryption errors 422
(`decrypt_failed`). At most four receive/inspect requests run concurrently;
additional requests receive 429 (`busy`). Active receives prevent idle
shutdown and drain before the server stops. Network I/O does not hold the
vault lock. Passive `GET /api/shares?poll=1` requests do not reset the idle
timeout; user requests and active shares still prevent idle shutdown.

`POST /api/shares` accepts `{project, env, name?, names?, all?, expires?,
no_password?, note?, attempts?}`. Provide exactly one of a nonempty `name`,
nonempty `names` array, or `all:true`. Duplicate or invalid names, conflicting
selectors, empty environments, and more than 500 secrets return 400 before
authentication. It prompts once for fresh owner authentication, including
for timed-unlocked environments. Sub-second or over-24h expiry and
over-500-character notes return 400; oversized values or combined bundles
return 413; the active-share limit returns 429. Returned share status
includes ordered `names`, `count`, and `all_env` (when true), alongside the
existing link/status fields.

Use `receive --allow-local` (or `MAC_SECRETS_ALLOW_LOCAL_SHARE=1`) for
loopback links; the UI allows them with `--share-tunnel none` or that same
environment variable. Otherwise recipients accept public HTTPS destinations.
The CLI also accepts the link from stdin when omitted or `-`, followed by
the password on the next line, avoiding link keys in process arguments.

Every share is in the audit log (`share.create`, `share.claim` with the
validated client IP (`CF-Connecting-IP` only for Cloudflare tunnels), `share.close` with the reason). The link,
key and password are never logged. Web UI audit writes are queued in FIFO
order and drained on shutdown; waiting for vault authentication does not
delay delivering claimed ciphertext.

## Server surface (per share)

| Route | |
|---|---|
| `GET /<id>` | recipient page; `/assets/*`, `/favicon.svg` |
| `GET /<id>/meta` | `{password, expires_at, attempts_left, claimed}` |
| `GET /<id>/ping` | 204, for the readiness probe |
| `POST /<id>/claim` | `{link_auth, claim, client_id}` → `{blob, lease}`; structured errors with `code`, `attempts_left` and `burned` |
| `POST /<id>/ack` | needs `link_auth`, `claim`, `lease`; ends the share |
| `POST /<id>/release` | same proofs and lease; releases the claim for another attempt |

Every response: strict CSP (`default-src 'none'`, scripts/styles from self),
`no-store`, `noindex`, `no-referrer`, `X-Frame-Options: DENY`, COOP. The Host
header must be the tunnel hostname or the loopback address; a browser POST
must come from that origin. Per-client buckets (burst 60, refill 2/s)
constrain requests; at most 1,024 client buckets are retained per share.

## The tunnel

`oneshot.Cloudflared` runs, per share:

```
cloudflared tunnel --no-autoupdate --loglevel info --metrics 127.0.0.1:<free> --url http://127.0.0.1:<free>
```

- A lightweight pipe-EOF watchdog is bound to the sender process: if the sender
  crashes abruptly (even via `SIGKILL`), the kernel closes the pipe immediately
  and the watchdog terminates `cloudflared`'s process group and removes its
  temp config so the public hostname cannot linger over a port later reused by
  another local service. Recorded PIDs are also reaped on the next share as
  defense in depth.
- In its own process group (Ctrl-C in the terminal doesn't race it); closed
  with SIGTERM, then SIGKILL after 3s.
- `TUNNEL_*` environment variables are dropped, so a configured token can't
  turn the quick tunnel into a named one.
- The hostname comes from cloudflared's `GET /quicktunnel` and readiness from
  `GET /ready`.
- Before printing the link, it waits until 1.1.1.1/8.8.8.8 resolve the new
  hostname and `/<id>/ping` answers through Cloudflare. Asking public DNS
  directly matters: querying the system resolver too early makes macOS cache
  "no such host" for that name. Typical time to a working link: 6–10s.
- Each cloudflared pid is recorded in `$TMPDIR/mac-secrets-tunnels/`; the next
  share stops any whose owner process died.

Quick tunnels need no Cloudflare account, but Cloudflare describes them as for
testing and development, with no uptime guarantee and a 200 in-flight request
limit, and without Server-Sent Events (nothing here uses SSE). Some corporate
filters block `trycloudflare.com`.

Cloudflare also rate-limits creating quick tunnels: after about 20 in a few
minutes (during development), new ones failed with HTTP 429 for over 40
minutes. `share` then fails at once with a message saying so. Normal use (a
few shares a day) is less likely to trigger that limit. A named tunnel
avoids repeated quick-tunnel creation but has its own limits.

`--tunnel none` (CLI) skips the tunnel; the link is the loopback URL, useful on
the same machine or in tests.

## Code map

| | |
|---|---|
| `internal/oneshot` | crypto, per-share server, `Start`/`Share`, `Manager` (web UI), `Receiver` (CLI and web UI recipient), tunnels |
| `internal/oneshot/page` | built recipient page (Vite, `ui/vite.share.config.ts`) |
| `internal/cli/share.go` | `share`, `receive` |
| `internal/web/shares.go` | `GET/POST/DELETE /api/shares` (`expires`, `no_password`, `note`, `attempts`) |
| `internal/web/receive.go` | `POST /api/receive/inspect`, `POST /api/receive` |
| `ui/src/share/` | recipient page source |

## Not built (yet)

- **Owner approval** before release (recipient sends a public key, owner
  compares a code and approves with Touch ID). The `t3/share-links` branch has
  that design with a long-lived server; it could be layered on as `--approve`.
- **A recipient page on a separate fixed origin** (e.g. GitHub Pages) that
  fetches the ciphertext from the tunnel over CORS. Cloudflare could then no
  longer alter the decrypting code.
- **Tailscale Funnel** as a transport: TLS ends on the Mac, so the browser
  path becomes end-to-end too, but the hostname is fixed rather than per share.
- **Named tunnel on your own domain** (`<random>.share.example.com`): avoids
  `trycloudflare.com` filters and the "testing only" caveat, needs a Cloudflare
  account and DNS setup.
