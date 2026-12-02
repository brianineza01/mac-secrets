import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { claimToken, deriveKeys, formatDotenv, isLinkKey, linkAuthToken, newClientId, normalizePassword, openBlob, toBase64 } from '../src/share/crypto.ts'

const vectors: Array<Record<'id' | 'key' | 'password' | 'name' | 'value' | 'note' | 'claim' | 'link_auth' | 'blob', string>> =
  JSON.parse(readFileSync(new URL('../../internal/oneshot/testdata/vectors.json', import.meta.url), 'utf8'))

type V2Vector = {
  id: string; key: string; password: string; title: string; note: string; claim: string; link_auth: string; blob: string
  secrets: Array<{ name: string; value: string }>
}

const v2Vectors: V2Vector[] =
  JSON.parse(readFileSync(new URL('../../internal/oneshot/testdata/vectors_v2.json', import.meta.url), 'utf8'))

for (const vector of v2Vectors) {
  test(`matches the Go claim and v2 bundle for ${vector.title}`, async () => {
    const keys = await deriveKeys(vector.id, vector.key, vector.password)
    assert.equal(claimToken(keys.claim), vector.claim)
    assert.equal(linkAuthToken(keys.linkAuth), vector.link_auth)

    const payload = await openBlob(vector.id, keys.encryption, vector.blob)
    assert.equal(payload.v, 2)
    assert.equal(payload.title, vector.title)
    assert.equal(payload.note, vector.note)
    assert.deepEqual(payload.secrets.map(({ name }) => name), vector.secrets.map(({ name }) => name))

    const [text, binary] = payload.secrets
    assert.equal(text.name, 'API_KEY')
    assert.equal(text.binary, false)
    assert.equal(text.value, 'cl\u00e9 \u65e5\u672c\u8a9e')
    assert.equal(toBase64(text.bytes), vector.secrets[0].value)
    assert.equal(binary.name, 'BINARY')
    assert.equal(binary.binary, true)
    assert.equal(binary.value, undefined)
    assert.deepEqual([...binary.bytes], [0x00, 0xff, 0x10])
  })
}

test('exposes a v1 payload as a single secret too', async () => {
  const vector = vectors[0]
  const payload = await openBlob(vector.id, (await deriveKeys(vector.id, vector.key, vector.password)).encryption, vector.blob)
  assert.equal(payload.secrets.length, 1)
  assert.equal(payload.secrets[0].name, vector.name)
  assert.equal(toBase64(payload.secrets[0].bytes), vector.value)
})

test('formats text secrets as dotenv the way Go does', () => {
  assert.equal(formatDotenv([
    { name: 'PLAIN', value: 'abc $HOME `x` "q"', binary: false },
    { name: 'APOS', value: "it's", binary: false },
    { name: 'MULTI', value: 'a\nb\r\\c "$d" `e`', binary: false },
    { name: 'EMPTY', value: '', binary: false },
  ]), [
    `PLAIN='abc $HOME \`x\` "q"'`,
    `APOS="it's"`,
    'MULTI="a\\nb\\r\\\\c \\"\\$d\\" \\`e\\`"',
    `EMPTY=''`,
    '',
  ].join('\n'))
})

test('leaves binary secrets out of dotenv output', async () => {
  const vector = v2Vectors[0]
  const { encryption } = await deriveKeys(vector.id, vector.key, vector.password)
  const { secrets } = await openBlob(vector.id, encryption, vector.blob)
  assert.equal(formatDotenv(secrets), "API_KEY='cl\u00e9 \u65e5\u672c\u8a9e'\n")
  assert.equal(formatDotenv([{ name: 'BINARY', binary: true }]), '')
})

for (const vector of vectors) {
  test(`matches the Go claim and payload for ${vector.name}`, async () => {
    const keys = await deriveKeys(vector.id, vector.key, vector.password)
    assert.equal(claimToken(keys.claim), vector.claim)
    assert.equal(linkAuthToken(keys.linkAuth), vector.link_auth)
    const payload = await openBlob(vector.id, keys.encryption, vector.blob)
    assert.equal(payload.v, 1)
    assert.equal(payload.name, vector.name)
    assert.equal(payload.value, vector.value)
    assert.equal(payload.note, vector.note || undefined)
  })
}

test('normalizes password case, spaces, tabs and hyphens', async () => {
  const vector = vectors[1]
  const alternate = ' ' + vector.password.toLowerCase().replaceAll('-', ' \t') + ' '
  assert.equal(claimToken((await deriveKeys(vector.id, vector.key, alternate)).claim), vector.claim)
})

test('derives the same link proof whatever the password', async () => {
  const [open, protectedShare] = [vectors[0], vectors[1]]
  for (const password of ['', 'wrong password', protectedShare.password]) {
    assert.equal(linkAuthToken((await deriveKeys(protectedShare.id, protectedShare.key, password)).linkAuth), protectedShare.link_auth)
  }
  assert.notEqual(open.link_auth, protectedShare.link_auth)
})

test('treats a password of only spaces and hyphens as no password', async () => {
  const vector = vectors[0]
  for (const password of ['---', '   ', ' - \t- ', '\u00a0\u2003']) {
    assert.equal(normalizePassword(password), '')
    const keys = await deriveKeys(vector.id, vector.key, password)
    assert.equal(claimToken(keys.claim), vector.claim)
    assert.equal(linkAuthToken(keys.linkAuth), vector.link_auth)
  }
})

test('ignores the same whitespace Go ignores in passwords', () => {
  assert.equal(normalizePassword('ab\n\u0085\u00a0\u3000c-d'), 'ABCD')
})

test('generates a fresh 32-byte client ID for each page load', () => {
  const first = newClientId()
  assert.match(first, /^[A-Za-z0-9_-]{43}$/)
  assert.notEqual(first, newClientId())
})

test('rejects an incomplete link key', async () => {
  const { id, key } = vectors[0]
  assert.equal(isLinkKey(key), true)
  for (const invalid of ['', key.slice(1), key + '=', key + '\n', key.slice(0, -1) + '!']) {
    assert.equal(isLinkKey(invalid), false)
    await assert.rejects(deriveKeys(id, invalid))
  }
})

test('authenticates the share ID along with the ciphertext', async () => {
  const vector = vectors[0]
  const { encryption } = await deriveKeys(vector.id, vector.key, vector.password)
  await assert.rejects(openBlob(vectors[1].id, encryption, vector.blob))
})
