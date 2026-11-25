# Remote access: passkeys and devices

Your Mac stays the vault. `mac-secrets serve` exposes a small public listener
through a tunnel. Two kinds of clients use it:

- **You, in a browser anywhere,** sign in with a **passkey**. A passkey
  confirmation replaces the Touch ID sheet.
- **Machines such as a VPS** (and the AI agents or prompts running on them)
  use an **enrolled device key** and `mac-secrets remote run`. The values they
  receive are encrypted to that device's key, so the tunnel only sees
  ciphertext.

The share-link feature (`/s/…`) runs on the same listener. See
[PUBLIC-LISTENER.md](PUBLIC-LISTENER.md) for the shared pieces.

## Setup

### 1. On the Mac

```sh
# Allow remote reads of chosen environments (Touch ID). Keep prod off.
mac-secrets -p myapp/ai env policy --unlock timed   # devices need a timed policy
mac-secrets -p myapp/ai env remote on
mac-secrets env ls                                  # REMOTE column

# Run the listener (keep it running; see the launchd example below)
mac-secrets serve --public-url https://secrets.example.com
```

### 2. Expose it with a tunnel (recommended: Cloudflare Tunnel)

```sh
brew install cloudflared
cloudflared tunnel login
cloudflared tunnel create mac-secrets
cloudflared tunnel route dns mac-secrets secrets.example.com
cat > ~/.cloudflared/config.yml <<'EOF'
tunnel: mac-secrets
credentials-file: /Users/you/.cloudflared/<tunnel-id>.json
ingress:
  - hostname: secrets.example.com
    service: http://127.0.0.1:8787
  - service: http_status:404
EOF
cloudflared tunnel run mac-secrets
```

Use a **named tunnel on your own domain**. A passkey is tied to one hostname,
so random `trycloudflare.com` addresses would break your passkeys every time
the address changes.

Optionally, put **Cloudflare Access** in front of the hostname (Zero Trust,
free for small teams) as a second gate:

- For the browser, use an Access policy such as an email one-time code.
- For the VPS, create a service token and give it to the device, either with
  `mac-secrets remote enroll … --header 'CF-Access-Client-Id: …' --header 'CF-Access-Client-Secret: …'`
  or through the `CF_ACCESS_CLIENT_ID` and `CF_ACCESS_CLIENT_SECRET` environment variables.

**Alternative: Tailscale.** If the VPS can join your tailnet, use
`tailscale serve --https=443 http://127.0.0.1:8787` with
`--public-url https://<mac>.<tailnet>.ts.net`. Traffic stays private and is
encrypted end to end, and nothing is public. Browsers can use it from devices
on the tailnet. Use `tailscale funnel` if you need it public. `serve` accepts
any https origin, so you can switch transports. Your passkeys belong to the old
hostname, though, so add new ones after switching.

### 3. Add a passkey

```sh
mac-secrets passkey add --name iphone       # Touch ID; prints a 10-minute one-time link
```

Open the link on the phone or computer that should hold the passkey and press
**Create passkey**. You are signed in. After that, visit
`https://secrets.example.com/r` and press **Sign in with a passkey**.

- `mac-secrets passkey ls` lists your passkeys.
- `mac-secrets passkey rm <id>` revokes one. It never prompts, and the
  passkey's sessions end on their next request.

### 4. Enroll the VPS

```sh
# Mac (Touch ID): prints the command to run on the VPS, valid 15 minutes
mac-secrets device add --name vps --env myapp/ai [--expires 2160h]

# VPS (Linux build: CGO_ENABLED=0 GOOS=linux go build ./cmd/mac-secrets)
mac-secrets remote enroll https://secrets.example.com <token>
mac-secrets remote status
mac-secrets remote ls
mac-secrets remote run -- claude          # secrets as environment variables
mac-secrets remote -p myapp/ai show API_KEY
```

The device can read an environment only when all of these hold:

1. The environment is in the device's `--env` list.
2. Remote access is on for it.
3. It has a timed policy.
4. It is currently unlocked.

Unlock it on the Mac (`mac-secrets unlock`) or from your phone: open the
environment in the browser page and press **Unlock**, which asks for your
passkey. **Lock now** in either place cuts the device off again.

- `mac-secrets device ls` lists devices.
- `mac-secrets device rm <id>` revokes one, without a prompt.

## What asks for what

| Action | Where | Needs |
|---|---|---|
| `env remote on`, `passkey add`, `device add` | Mac | Touch ID |
| `env remote off`, `passkey rm`, `device rm`, Lock | Mac / browser | nothing |
| Sign in | browser | passkey with user verification (Face ID, Touch ID or PIN) |
| Reveal in an `always` environment | browser | a fresh passkey confirmation, bound to that exact request |
| Reveal in a timed environment | browser | passkey once to unlock (or Mac unlock), then nothing until it locks |
| Unlock | browser | a fresh passkey confirmation |
| Read | device | signed request; the environment must be timed and unlocked |

Nothing that arrives through the listener ever opens a Touch ID sheet on the
Mac. Nobody is there to see it, and a stranger could otherwise flood you with
prompts until you approved one by reflex. Every remote reveal is written to
the audit log with the passkey or device name and the client IP, for example
`remote-show (passkey iphone, 203.0.113.9)` or `device-read (vps #1, …)`.
Remote unlocks record `remote passkey iphone (…)` as the requester.

## Security model

- **Passkeys.** Registration and every login or confirmation require user
  verification. Ceremonies expire after 5 minutes and can be answered only
  once. A confirmation is bound to its session and to the exact request
  (environment and secret names). Sign counts are tracked, and a detected
  clone is rejected. The relying party ID is the public hostname.
- **Sessions.** They live in the `serve` process memory, so restarting `serve`
  signs everyone out. They expire after 30 minutes idle and 12 hours in all.
  The cookie is `__Host-`, HttpOnly, Secure and SameSite=Strict. POSTs also
  need the exact Origin and a per-session CSRF header.
- **Devices.** Each device has two P-256 keys, one for ECDSA request signing
  and one for ECDH. Every request signs origin, method, path, time (±2
  minutes), a nonce (replays are rejected) and a hash of the body. Values come
  back as an envelope sealed to the device's encryption key and bound to the
  device, the environment and the request nonce. The identity file is
  `~/.config/mac-secrets/remote.json`, mode 0600 (override it with
  `MAC_SECRETS_REMOTE_CONFIG`). Anyone who copies that file is that device
  until you revoke it.
- **Database tampering.** Passkeys, devices, enrollment links and the
  per-environment remote switch are HMAC-bound to a subkey of the Keychain
  master key, as unlock grants are. Editing `secrets.db` cannot add a passkey,
  widen a device's scope or turn remote access on. Enrollment tokens are stored
  only as SHA-256 hashes.
- **Rate limits.** Passkey and enrollment attempts are limited per client IP
  (Cloudflare's `CF-Connecting-IP`; see `--client-ip-header`). Failed
  assertions, bad tokens and bad signatures lock that IP out for 10 minutes
  after 10 failures.
- **The listener** binds loopback only. It answers only for the configured
  host, never serves the admin UI or `/api/*`, and sends the same strict CSP
  and headers as the admin UI, plus HSTS on https.

### What Cloudflare (or any TLS-terminating tunnel) can see

Cloudflare Tunnel ends TLS at Cloudflare's edge.

- **Browser.** Cloudflare sees the browser traffic, including revealed values,
  and serves the page's JavaScript, so it could change it. Using the browser
  page means trusting Cloudflare as much as your own server.
- **Devices.** The CLI is not served by the tunnel and values are sealed to the
  device key, so Cloudflare sees only ciphertext and metadata (names,
  environments, timing).

With Tailscale, TLS ends on your Mac, so neither path is exposed to the relay.

## Alternatives considered

### Passkeys as real decryption keys (WebAuthn PRF), not built yet

Today Touch ID and passkeys are both **checks that mac-secrets enforces**.
Values are encrypted under the Keychain master key, which mac-secrets reads
without a sheet (REQ-6: no signed binary, so no `SecAccessControl`). Remote
access therefore needs the Mac online, and its security equals the local
model's.

The stronger design uses the WebAuthn **PRF** extension, supported by iCloud
Keychain, Google Password Manager, 1Password, YubiKeys, Chrome, Safari 18+
and Firefox 135+:

1. Split the master key into a data key and per-slot wrapping keys, the way
   LUKS uses key slots. The Keychain is one slot. Each passkey is another, with
   wrapping key = HKDF(PRF(passkey, salt)).
2. A browser that signs in with PRF can unwrap the data key itself. An
   encrypted copy of the vault could then live on the VPS and work while the
   Mac is asleep or offline.
3. Costs: re-wrapping on key changes, syncing a copy of the vault, conflict
   handling, and recovery when every passkey is lost.

Groundwork is in place. Registration already requests PRF and records whether
each passkey supports it (the `PRF` column of `passkey ls`), so slots can be
added later without re-registering. Worth building if the Mac being offline
turns out to matter.

### A pending-approval queue for devices

Instead of the Mac minting a one-time token (`device add`), the VPS could ask
to join and wait for you to approve it with Touch ID, like the share-link
requests. Pre-authorizing on the Mac is simpler and leaves nothing for a
stranger to spam, so it was chosen. The share-link approval queue covers the
"someone else asks" case.

### Approving device reads one by one

`always` environments could queue device reads for a passkey or Touch ID
approval instead of refusing them. Agents run unattended, so the
timed-unlock model ("unlock for 4h from your phone, the agent reads, it locks
itself") fits better and reuses the existing grants.

## Keeping `serve` running (launchd)

```xml
<!-- ~/Library/LaunchAgents/com.mac-secrets.serve.plist -->
<plist version="1.0"><dict>
  <key>Label</key><string>com.mac-secrets.serve</string>
  <key>ProgramArguments</key><array>
    <string>/usr/local/bin/mac-secrets</string><string>serve</string>
    <string>--public-url</string><string>https://secrets.example.com</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict></plist>
```

Then load it with `launchctl load ~/Library/LaunchAgents/com.mac-secrets.serve.plist`.
It must run in your login session, because the Keychain holding the master
key is your login Keychain.
