// WebCrypto side of internal/crypto/share.go. Keep the two in sync; the
// vector in internal/crypto/testdata/share_go.json is checked by both
// (`npm run test:share` and `go test ./internal/crypto`).
//
//   pw    = PBKDF2-SHA256(normalize(password), "mac-secrets:share-password:v1|" + id, ITERATIONS)
//   key   = HKDF-SHA256(linkSecret || pw, salt "mac-secrets:share:v1", info "mac-secrets:share-key:v1|" + id)
//   proof = HMAC-SHA256(HKDF(key, salt, "mac-secrets:share-proof:v1|" + id), recipientPub)
//   code  = SHA-256("mac-secrets:share-code:v1|" + id + "|" || recipientPub)[0:4] mod 1e6

export const ITERATIONS = 210_000

const enc = new TextEncoder()
const SALT = enc.encode('mac-secrets:share:v1')

function concat(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let i = 0
  for (const p of parts) {
    out.set(p, i)
    i += p.length
  }
  return out
}

export function b64urlDecode(text: string): Uint8Array<ArrayBuffer> {
  const padded = text.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (text.length % 4)) % 4)
  const s = atob(padded)
  const out = new Uint8Array(s.length)
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i)
  return out
}

/** Case, spaces and dashes don't matter, matching NormalizeSharePassword. */
export function normalizePassword(password: string): string {
  return password.toUpperCase().replace(/[-\s]/g, '')
}

async function hkdf(ikm: Uint8Array<ArrayBuffer>, info: string): Promise<Uint8Array<ArrayBuffer>> {
  const key = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits'])
  const bits = await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: SALT, info: enc.encode(info) }, key, 256)
  return new Uint8Array(bits)
}

/** The share key: the envelope psk and the proof key's source. */
export async function shareKey(shareId: string, linkSecret: string, password: string, iterations = ITERATIONS): Promise<Uint8Array<ArrayBuffer>> {
  const secret = b64urlDecode(linkSecret)
  if (secret.length !== 16) throw new Error('This link is incomplete. Open the full link you were sent.')
  const pw = normalizePassword(password)
  if (!pw) throw new Error('Enter the password.')
  const pwKey = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveBits'])
  const stretched = new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode('mac-secrets:share-password:v1|' + shareId), iterations },
      pwKey,
      256,
    ),
  )
  return hkdf(concat(secret, stretched), 'mac-secrets:share-key:v1|' + shareId)
}

export async function shareProof(key: Uint8Array<ArrayBuffer>, shareId: string, recipientPub: Uint8Array<ArrayBuffer>): Promise<Uint8Array> {
  const proofKey = await hkdf(key, 'mac-secrets:share-proof:v1|' + shareId)
  const hmac = await crypto.subtle.importKey('raw', proofKey, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
  return new Uint8Array(await crypto.subtle.sign('HMAC', hmac, recipientPub))
}

export async function shareCode(shareId: string, recipientPub: Uint8Array): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', concat(enc.encode('mac-secrets:share-code:v1|' + shareId + '|'), recipientPub)))
  const n = new DataView(digest.buffer).getUint32(0) % 1_000_000
  const s = String(n).padStart(6, '0')
  return s.slice(0, 3) + ' ' + s.slice(3)
}

export const shareInfo = (shareId: string, requestId: string) => `mac-secrets:share:v1|${shareId}|${requestId}`
