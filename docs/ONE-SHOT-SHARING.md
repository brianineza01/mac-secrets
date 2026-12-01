# One-shot sharing

`mac-secrets share <key>` (or **Share** in the web UI) gives one secret its own
short-lived web server and its own Cloudflare quick tunnel. The link works
once, then the server and the tunnel shut down.

```
Mac                                              Cloudflare edge           Recipient
───                                              ───────────────           ─────────
Touch ID → read secret
seal: AES-256-GCM, key from K (+ password)
http.Server on 127.0.0.1:<random>    ── holds ciphertext + SHA-256(claim) only
cloudflared tunnel --url http://127.0.0.1:<random>
wait: /quicktunnel → hostname, /ready → 200,
      1.1.1.1 resolves it, GET https://<host>/<id>/ping → 204
print https://<words>.trycloudflare.com/<id>#<K>   (+ password)
                                                                           GET /<id>        page only
                                                                           GET /<id>/meta   password? expiry?
                                                                           click Reveal (never automatic)
            ◄──────────────── POST /<id>/claim {claim} ──────────────────
check SHA-256(claim) → send blob once ───────────────────────────────────► decrypt in the browser / CLI
            ◄──────────────── POST /<id>/ack ────────────────────────────
shut down server, SIGTERM cloudflared's process group, audit "share.close delivered"
```

## Lifecycle

| Ends because | Reason | Counts as shared |
|---|---|---|
| Recipient decrypted and acknowledged | `delivered` | yes |
| Claimed, no ack within 30s (lost response; a retry with the same token works meanwhile) | `claimed` | yes |
| Expiry (default 15m, max 24h, counted from when the link works) | `expired` | no |
| 5 wrong claims (`--attempts` 1–20, or the dialog's "Wrong passwords allowed") | `burned` | no |
| Ctrl-C, `DELETE /api/shares`, closing the web UI | `revoked` | no |
| cloudflared exits on its own | `failed` | no |

Once a share closes its server is gone, so reloading the link shows the
browser's or Cloudflare's own "can't reach" error page, not a mac-secrets page.

Loading the page or `/meta` never uses a share up, so chat-app link previews are
harmless. Bots never see the fragment, so they can't produce a claim token.

While a share is live, `caffeinate -i -w <pid>` keeps the Mac from idle sleep.
Closing the lid still ends it (the tunnel drops and the share closes as `failed`).

## Encryption

```
pw    = PBKDF2-SHA256(normalize(password), "mac-secrets:oneshot-password:v1|" + id, 210 000)   (if any)
ikm   = K(32 random bytes, the #fragment) || pw
enc   = HKDF-SHA256(ikm, salt "mac-secrets:oneshot:v1", info "enc|"   + id)
claim = HKDF-SHA256(ikm, salt "mac-secrets:oneshot:v1", info "claim|" + id)
blob  = nonce || AES-256-GCM(enc, {"v":1,"name","value","note"}, aad "mac-secrets:oneshot:v1|" + id)
```

- The server process holds `id`, `SHA-256(claim)` and `blob`. It never has `K`
  or the password, so neither it, the tunnel, nor anything on the path can decrypt.
- The claim token is derived from the same secrets, so only someone with the
  link **and** the password gets the ciphertext. Five wrong tries destroy it.
  Offline guessing isn't possible because the blob is never released to a wrong
  claim.
- The password (`7KQM-4X29-PRT3`, ~59 bits) is meant to travel another way than
  the link (say it on a call, send it in a different app). `--no-password`
  skips it; then the link alone is enough.
- Go (`internal/oneshot/crypto.go`) and the browser (`ui/src/share/crypto.ts`)
  are checked against the same vectors: `go test ./internal/oneshot`,
  `npm run test:oneshot`.

## Who can see what

| | Cloudflare / network, passive | Cloudflare tampering with the page |
|---|---|---|
| Browser recipient | ciphertext and a single-use claim token | could alter the JavaScript it serves and read the fragment |
| `mac-secrets receive <link>` | ciphertext and a single-use claim token | nothing: the decrypting code is local |

TLS ends at Cloudflare's edge, and the tunnel serves the recipient page. No
in-page check can defend against a page that has been altered. For high-value
secrets, have the recipient use `mac-secrets receive` (it also builds for Linux)
or **Receive a link** in their own web UI.

### Receiving in the web UI

`POST /api/receive/inspect {link}` reads `/meta` (doesn't use the link up).
`POST /api/receive {link, password, save, project, env, name}` claims and
decrypts with the same Go `Receiver` as the CLI, so no code from the sender's
tunnel runs. With `save` it checks the target environment and name before
claiming (409, link untouched); if saving still fails after the claim, the
response carries the value and `save_error` so it isn't lost. Wrong password
is 422 with the attempts left; a closed share 410 (or 502 once its server is
gone). These requests don't hold the vault lock while on the network.

Every share is in the audit log (`share.create`, `share.claim` with the
client IP from `CF-Connecting-IP`, `share.close` with the reason). The link,
key and password are never logged.

## Server surface (per share)

| Route | |
|---|---|
| `GET /<id>` | recipient page; `/assets/*`, `/favicon.svg` |
| `GET /<id>/meta` | `{password, expires_at, attempts_left, claimed}` |
| `GET /<id>/ping` | 204, for the readiness probe |
| `POST /<id>/claim` | `{claim}` → `{blob}`; 403 + `attempts_left`; 410 when closed |
| `POST /<id>/ack` | needs the claim token; ends the share |

Every response: strict CSP (`default-src 'none'`, scripts/styles from self),
`no-store`, `noindex`, `no-referrer`, `X-Frame-Options: DENY`, COOP. The Host
header must be the tunnel hostname or the loopback address; a browser POST
must come from that origin. A 60-request burst / 2 per second bucket limits
each share.

## The tunnel

`oneshot.Cloudflared` runs, per share:

```
cloudflared tunnel --no-autoupdate --loglevel info --metrics 127.0.0.1:<free> --url http://127.0.0.1:<port>
```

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
few shares a day) doesn't come close; a named tunnel would avoid it entirely.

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
