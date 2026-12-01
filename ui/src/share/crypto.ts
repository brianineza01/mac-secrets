const salt = 'mac-secrets:oneshot:v1'
const encoder = new TextEncoder()

function decodeUrl(value: string) {
  return Uint8Array.from(atob(value.replace(/-/g, '+').replace(/_/g, '/')), (char) => char.charCodeAt(0))
}

export function isLinkKey(value: string): boolean {
  // A 32-byte key leaves two zero pad bits in its final base64url character.
  return /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(value)
}

function normalizePassword(password: string): string {
  return Array.from(password.replace(/[- \t]/g, ''), (char) => {
    const upper = char.toUpperCase()
    if ([...upper].length === 1) return upper

    // Go uses simple Unicode uppercase, which preserves one code point per letter.
    const code = char.codePointAt(0)!
    if (/^[ᾀ-ᾇᾐ-ᾗᾠ-ᾧ]$/.test(char)) return String.fromCodePoint(code + 8)
    if (/^[ᾳῃῳ]$/.test(char)) return String.fromCodePoint(code + 9)
    return char
  }).join('')
}

export async function deriveKeys(id: string, keyB64: string, password = '') {
  if (!isLinkKey(keyB64)) throw new Error('Invalid link key')

  const key = decodeUrl(keyB64)
  const ikm = new Uint8Array(password ? 64 : 32)
  ikm.set(key)
  const subtle = globalThis.crypto.subtle

  if (password) {
    const passwordKey = await subtle.importKey('raw', encoder.encode(normalizePassword(password)), 'PBKDF2', false, ['deriveBits'])
    const bits = await subtle.deriveBits({
      name: 'PBKDF2',
      hash: 'SHA-256',
      salt: encoder.encode('mac-secrets:oneshot-password:v1|' + id),
      iterations: 210_000,
    }, passwordKey, 256)
    ikm.set(new Uint8Array(bits), key.length)
  }

  const material = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveKey', 'deriveBits'])
  const hkdf = (purpose: string) => ({
    name: 'HKDF',
    hash: 'SHA-256',
    salt: encoder.encode(salt),
    info: encoder.encode(purpose + '|' + id),
  })
  const [encryption, claim] = await Promise.all([
    subtle.deriveKey(hkdf('enc'), material, { name: 'AES-GCM', length: 256 }, false, ['decrypt']),
    subtle.deriveBits(hkdf('claim'), material, 256),
  ])
  return { encryption, claim }
}

export function claimToken(claim: ArrayBuffer): string {
  return btoa(String.fromCharCode(...new Uint8Array(claim))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

export type Payload = {
  v: 1
  name: string
  value: string
  note?: string
}

export async function openBlob(id: string, key: CryptoKey, blobB64: string): Promise<Payload> {
  const blob = decodeUrl(blobB64)
  const plaintext = await globalThis.crypto.subtle.decrypt({
    name: 'AES-GCM',
    iv: blob.subarray(0, 12),
    additionalData: encoder.encode(salt + '|' + id),
  }, key, blob.subarray(12))
  const payload = JSON.parse(new TextDecoder().decode(plaintext))
  if (payload?.v !== 1 || typeof payload.name !== 'string'
      || (payload.value !== null && typeof payload.value !== 'string')
      || (payload.note !== undefined && typeof payload.note !== 'string')) {
    throw new Error('Unknown share format')
  }
  if (payload.value === null) payload.value = ''
  return payload
}
