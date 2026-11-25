// Cross-checks ui/src/public/envelope.ts against internal/crypto/envelope.go.
//   node scripts/envelope-vectors.ts            verify both vector files
//   node scripts/envelope-vectors.ts --update   rewrite envelope_js.json
import { readFileSync, writeFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { b64decode, b64encode, openEnvelope, sealTo, type Envelope } from '../src/public/envelope.ts'

type Vector = {
  recipient_jwk: JsonWebKey
  recipient_pub: string
  info: string
  psk: string
  plaintext: string
  envelope: Envelope
}

const dir = fileURLToPath(new URL('../../internal/crypto/testdata/', import.meta.url))
const enc = new TextEncoder()

async function importPrivate(jwk: JsonWebKey): Promise<CryptoKey> {
  return crypto.subtle.importKey('jwk', jwk, { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits'])
}

if (process.argv.includes('--update')) {
  const pair = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits'])
  const jwk = await crypto.subtle.exportKey('jwk', pair.privateKey)
  const pub = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey))
  const plaintext = enc.encode('value from WebCrypto ✓')
  const psk = enc.encode('vector psk')
  const info = 'mac-secrets:vector:v1|js'
  const envelope = await sealTo(pub, plaintext, info, psk)
  const v: Vector = {
    recipient_jwk: { kty: 'EC', crv: 'P-256', d: jwk.d, x: jwk.x, y: jwk.y },
    recipient_pub: b64encode(pub),
    info,
    psk: b64encode(psk),
    plaintext: b64encode(plaintext),
    envelope,
  }
  writeFileSync(dir + 'envelope_js.json', JSON.stringify(v, null, 2) + '\n')
}

for (const name of ['envelope_go.json', 'envelope_js.json']) {
  const v = JSON.parse(readFileSync(dir + name, 'utf8')) as Vector
  const priv = await importPrivate(v.recipient_jwk)
  const pt = await openEnvelope(priv, b64decode(v.recipient_pub), v.envelope, v.info, b64decode(v.psk))
  if (b64encode(pt) !== v.plaintext) throw new Error(`${name}: plaintext mismatch`)
  console.log(`${name}: ok`)
}
