// WebCrypto side of internal/crypto/envelope.go. Keep the two in sync; the
// vectors in internal/crypto/testdata are checked by both (`npm run test:envelope`
// and `go test ./internal/crypto`).
//
//   shared = ECDH(ephemeral, recipient)              32-byte x coordinate
//   key    = HKDF-SHA256(ikm = shared || psk, salt = epk || recipientPub, info)
//   ct     = AES-256-GCM(key, nonce, plaintext, aad = info)

export type Envelope = { v: 1; epk: string; nonce: string; ct: string }

const enc = new TextEncoder()

export function b64encode(bytes: Uint8Array): string {
  let s = ''
  for (const b of bytes) s += String.fromCharCode(b)
  return btoa(s)
}

export function b64decode(text: string): Uint8Array<ArrayBuffer> {
  const s = atob(text)
  const out = new Uint8Array(s.length)
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i)
  return out
}

function concat(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let i = 0
  for (const p of parts) {
    out.set(p, i)
    i += p.length
  }
  return out
}

const P256 = { name: 'ECDH', namedCurve: 'P-256' } as const

/** A fresh recipient key pair; the private key is not extractable. */
export async function generateRecipient(): Promise<{ privateKey: CryptoKey; publicKey: Uint8Array<ArrayBuffer> }> {
  const pair = await crypto.subtle.generateKey(P256, false, ['deriveBits'])
  const publicKey = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey))
  return { privateKey: pair.privateKey, publicKey }
}

async function aesKey(
  priv: CryptoKey,
  peer: Uint8Array<ArrayBuffer>,
  epk: Uint8Array,
  recipient: Uint8Array,
  info: Uint8Array<ArrayBuffer>,
  psk: Uint8Array,
): Promise<CryptoKey> {
  const peerKey = await crypto.subtle.importKey('raw', peer, P256, false, [])
  const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: peerKey }, priv, 256))
  const ikm = await crypto.subtle.importKey('raw', concat(shared, psk), 'HKDF', false, ['deriveKey'])
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: concat(epk, recipient), info },
    ikm,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  )
}

/** Opens an envelope sealed to the key pair from generateRecipient. */
export async function openEnvelope(
  privateKey: CryptoKey,
  publicKey: Uint8Array,
  envelope: Envelope,
  info: string,
  psk: Uint8Array = new Uint8Array(),
): Promise<Uint8Array> {
  if (envelope.v !== 1 || !info) throw new Error('unsupported envelope')
  const epk = b64decode(envelope.epk)
  const infoBytes = enc.encode(info)
  const key = await aesKey(privateKey, epk, epk, publicKey, infoBytes, psk)
  const pt = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: b64decode(envelope.nonce), additionalData: infoBytes },
    key,
    b64decode(envelope.ct),
  )
  return new Uint8Array(pt)
}

/** Seals plaintext to a raw (uncompressed) P-256 public key. */
export async function sealTo(
  recipient: Uint8Array<ArrayBuffer>,
  plaintext: Uint8Array<ArrayBuffer>,
  info: string,
  psk: Uint8Array = new Uint8Array(),
): Promise<Envelope> {
  if (!info) throw new Error('envelope info must not be empty')
  const eph = await crypto.subtle.generateKey(P256, false, ['deriveBits'])
  const epk = new Uint8Array(await crypto.subtle.exportKey('raw', eph.publicKey))
  const infoBytes = enc.encode(info)
  const key = await aesKey(eph.privateKey, recipient, epk, recipient, infoBytes, psk)
  const nonce = crypto.getRandomValues(new Uint8Array(12))
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: infoBytes }, key, plaintext))
  return { v: 1, epk: b64encode(epk), nonce: b64encode(nonce), ct: b64encode(ct) }
}
