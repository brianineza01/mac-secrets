import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { claimToken, deriveKeys, isLinkKey, openBlob } from '../src/share/crypto.ts'

const vectors: Array<Record<'id' | 'key' | 'password' | 'name' | 'value' | 'note' | 'claim' | 'blob', string>> =
  JSON.parse(readFileSync(new URL('../../internal/oneshot/testdata/vectors.json', import.meta.url), 'utf8'))

for (const vector of vectors) {
  test(`matches the Go claim and payload for ${vector.name}`, async () => {
    const keys = await deriveKeys(vector.id, vector.key, vector.password)
    assert.equal(claimToken(keys.claim), vector.claim)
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
