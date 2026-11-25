# Public listener: shared contract

`mac-secrets serve --public-url https://secrets.example.com` runs one
long-lived listener on loopback (default `127.0.0.1:8787`) that a tunnel
exposes. Remote access (passkeys, devices) and share links both live on it.
The loopback admin UI (`mac-secrets ui`, `/api/*`) is never served here.

## Pieces

| Piece | Where | Use |
|---|---|---|
| Listener, Host/Origin checks, headers, rate limiter, JSON helpers | `internal/public` | `public.Server`: `Handle`, `ServePage`, `CheckBrowserPost`, `Decode`, `ClientIP`, `CookieName`, `NewLimiter` |
| Feature registration | `internal/cli/serve.go` | Add `serve_<feature>.go` with `func init() { publicFeatures = append(publicFeatures, PublicFeature{...}) }`; extra CLI commands go in `remoteCommands` the same way |
| Delivery encryption (P-256 ECDH + HKDF-SHA256 + AES-256-GCM) | `internal/crypto/envelope.go`, `ui/src/public/envelope.ts` | `SealTo(recipientPub, plaintext, info, psk)` / `openEnvelope(...)`. `info` must name the purpose and context, e.g. `mac-secrets:share:v1|<shareId>|<requestId>`. Cross-checked by `go test ./internal/crypto` and `npm run test:envelope` |
| Browser page | `ui/public.html` → `ui/src/public/main.tsx` | Routes by path prefix: `/r` → `src/public/remote/`, `/s/` → `src/public/share/`. Each feature owns its folder |
| Database | `internal/store/migrations.go` | Migration 3 = remote access, 4 = share links |

## Rules for features

- **Route prefixes:** `/r/` is browser remote access, `/d/` is device (CLI) access, `/s/` is share links. Register exact Go 1.22 patterns, e.g. `GET /s/{id}`.
- **Checks on every route:** browser POSTs call `CheckBrowserPost`, and device requests call `CheckJSON` plus their own signature check. Rate-limit by `ClientIP(r)`.
- **Nobody is at the Mac:** a public request must never open a Touch ID sheet on its own. Approvals that need Touch ID happen in the CLI or the admin UI.
- **Tunnel visibility:** Cloudflare Tunnel ends TLS at Cloudflare, which sees plain HTTP and serves the page's JavaScript. Values meant only for one recipient go in an envelope. For browser recipients, say so in the docs.
- **Audit log:** every action goes to the append-only `events` table. Reveals are fail-closed, as elsewhere.

## Share links (`/s/`)

Registered by `internal/cli/serve_share.go`; handlers in `internal/sharelink`.

| Route | Does |
|---|---|
| `GET /s/{id}` | Recipient page (`ui/src/public/share/`). The link secret is in the fragment |
| `POST /s/{id}/requests` | `{public_key, proof, name}`: verifies the proof (`internal/crypto/share.go`), queues the request, notifies the owner. 10/min per IP |
| `GET /s/{id}/requests/{rid}?wait=25` | Long-poll. Returns the envelope once (`info = mac-secrets:share:v1\|<id>\|<rid>`, `psk` = share key), then `delivered` |

Approval happens only in the CLI (`share approve`) or the admin UI, always with Touch ID. Running `serve` stores its origin in meta `share_origin`, so new links default to it.
