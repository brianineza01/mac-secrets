// Cross-checks ui/src/public/share/shareCrypto.ts against internal/crypto/share.go.
//   node scripts/share-vectors.ts
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { b64decode, b64encode, openEnvelope, type Envelope } from '../src/public/envelope.ts'
import { shareCode, shareInfo, shareKey, shareProof } from '../src/public/share/shareCrypto.ts'

type Vector = {
  share_id: string
  request_id: string
  link_secret: string
  password: string
  iterations: number
  recipient_jwk: JsonWebKey
  recipient_pub: string
  key: string
  proof: string
  code: string
  info: string
  plaintext: string
  envelope: Envelope
}

const path = fileURLToPath(new URL('../../internal/crypto/testdata/share_go.json', import.meta.url))
const v = JSON.parse(readFileSync(path, 'utf8')) as Vector
const pub = b64decode(v.recipient_pub)

const key = await shareKey(v.share_id, v.link_secret, v.password, v.iterations)
if (b64encode(key) !== v.key) throw new Error('share key mismatch')
if (b64encode(await shareProof(key, v.share_id, pub)) !== v.proof) throw new Error('proof mismatch')
if ((await shareCode(v.share_id, pub)) !== v.code) throw new Error('code mismatch')
if (shareInfo(v.share_id, v.request_id) !== v.info) throw new Error('info mismatch')

const priv = await crypto.subtle.importKey('jwk', v.recipient_jwk, { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits'])
const pt = await openEnvelope(priv, pub, v.envelope, v.info, key)
if (b64encode(pt) !== v.plaintext) throw new Error('plaintext mismatch')
console.log('share_go.json: ok')
