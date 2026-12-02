const salt = 'mac-secrets:oneshot:v1'
const linkAuthSalt = 'mac-secrets/oneshot/v1/link-auth'
const encoder = new TextEncoder()

function decodeUrl(value: string) {
  return Uint8Array.from(atob(value.replace(/-/g, '+').replace(/_/g, '/')), (char) => char.charCodeAt(0))
}

export function isLinkKey(value: string): boolean {
  // A 32-byte key leaves two zero pad bits in its final base64url character.
  return /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(value)
}

// Mirrors Go's unicode.IsSpace plus '-'.
const ignoredInPassword = /[-\t\n\v\f\r \u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]/g

export function normalizePassword(password: string): string {
  return Array.from(password.replace(ignoredInPassword, ''), (char) => {
    const upper = char.toUpperCase()
    if ([...upper].length === 1) return upper

    // Go uses simple Unicode uppercase, which preserves one code point per letter.
    const code = char.codePointAt(0)!
    if (/^[ᾀ-ᾇᾐ-ᾗᾠ-ᾧ]$/.test(char)) return String.fromCodePoint(code + 8)
    if (/^[ᾳῃῳ]$/.test(char)) return String.fromCodePoint(code + 9)
    return char
  }).join('')
}

export async function deriveKeys(id: string, keyB64: string, rawPassword = '') {
  if (!isLinkKey(keyB64)) throw new Error('Invalid link key')

  const key = decodeUrl(keyB64)
  const password = normalizePassword(rawPassword)
  const ikm = new Uint8Array(password ? 64 : 32)
  ikm.set(key)
  const subtle = globalThis.crypto.subtle

  if (password) {
    const passwordKey = await subtle.importKey('raw', encoder.encode(password), 'PBKDF2', false, ['deriveBits'])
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
  // The link proof depends on the link key alone, so a wrong password never costs the sender the link itself.
  const authMaterial = await subtle.importKey('raw', key, 'HKDF', false, ['deriveBits'])
  const [encryption, claim, linkAuth] = await Promise.all([
    subtle.deriveKey(hkdf('enc'), material, { name: 'AES-GCM', length: 256 }, false, ['decrypt']),
    subtle.deriveBits(hkdf('claim'), material, 256),
    subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: encoder.encode(linkAuthSalt), info: encoder.encode(id) }, authMaterial, 256),
  ])
  return { encryption, claim, linkAuth }
}

export function claimToken(bytes: ArrayBuffer | Uint8Array): string {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes)
  return btoa(String.fromCharCode(...view)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

export const linkAuthToken = claimToken

export function newClientId(): string {
  return claimToken(globalThis.crypto.getRandomValues(new Uint8Array(32)))
}

export type OpenedSecret = {
  name: string
  value?: string
  bytes: Uint8Array
  binary: boolean
}

export type Payload = {
  v: 1 | 2
  // v1 only: the single secret's name and Base64 value.
  name?: string
  value?: string
  title?: string
  note?: string
  secrets: OpenedSecret[]
}

export function bytesFromBase64(base64: string): Uint8Array {
  return Uint8Array.from(atob(base64), (char) => char.charCodeAt(0))
}

export function openSecret(name: string, base64: string): OpenedSecret {
  const bytes = bytesFromBase64(base64)
  // NUL is valid UTF-8, but it has no place in text or .env output, so such values are treated as binary.
  if (bytes.includes(0)) return { name, bytes, binary: true }
  try {
    return { name, value: new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes), bytes, binary: false }
  } catch {
    return { name, bytes, binary: true }
  }
}

export function toBase64(bytes: Uint8Array): string {
  let text = ''
  for (let i = 0; i < bytes.length; i += 0x8000) text += String.fromCharCode(...bytes.subarray(i, i + 0x8000))
  return btoa(text)
}

// Quotes one value the way the Go dotenv package does.
function quoteDotenv(value: string): string {
  if (!/['\n\r]/.test(value)) return "'" + value + "'"
  return '"' + value.replace(/[\\"\n\r$`]/g, (char) => (char === '\n' ? '\\n' : char === '\r' ? '\\r' : '\\' + char)) + '"'
}

// Only plain identifiers are safe to emit as dotenv keys.
export function isValidEnvKey(name: string): boolean {
  return /^[A-Za-z_][A-Za-z0-9_]*$/.test(name)
}

type DotenvItem = { name: string; value?: string; binary: boolean }

export const isExportable = (item: DotenvItem) => !item.binary && item.value !== undefined && isValidEnvKey(item.name)

// Binary secrets and names that are not valid environment variable names have no dotenv form, so they are left out.
export function formatDotenv(items: ReadonlyArray<DotenvItem>): string {
  return items
    .filter(isExportable)
    .map((item) => `${item.name}=${quoteDotenv(item.value!)}\n`)
    .join('')
}

const isText = (value: unknown) => typeof value === 'string'

export async function openBlob(id: string, key: CryptoKey, blobB64: string): Promise<Payload> {
  const blob = decodeUrl(blobB64)
  const plaintext = await globalThis.crypto.subtle.decrypt({
    name: 'AES-GCM',
    iv: blob.subarray(0, 12),
    additionalData: encoder.encode(salt + '|' + id),
  }, key, blob.subarray(12))
  return parsePayload(JSON.parse(new TextDecoder().decode(plaintext)))
}

// The sender omits `value` for an empty secret, so a missing or null value means zero bytes.
export function parsePayload(payload: any): Payload {
  const optional = (value: unknown) => value === undefined || isText(value)
  if (!optional(payload?.note) || !optional(payload?.title)) throw new Error('Unknown share format')

  if (payload.v === 1) {
    if (!isText(payload.name) || (payload.value != null && !isText(payload.value))) throw new Error('Unknown share format')
    const value = payload.value ?? ''
    return { v: 1, name: payload.name, value, note: payload.note, title: payload.title, secrets: [openSecret(payload.name, value)] }
  }

  if (payload.v === 2 && Array.isArray(payload.secrets) && payload.secrets.length > 0) {
    const secrets = payload.secrets.map((item: { name?: unknown; value?: unknown }) => {
      if (!item || !isText(item.name) || (item.value != null && !isText(item.value))) throw new Error('Unknown share format')
      return openSecret(item.name as string, (item.value as string | null) ?? '')
    })
    return { v: 2, note: payload.note, title: payload.title, secrets }
  }
  throw new Error('Unknown share format')
}
