import assert from 'node:assert/strict'
import { test } from 'node:test'
import { parseShareExpiry } from '../src/share-options.ts'

test('formats custom share expiry as a Go duration in minutes', () => {
  assert.equal(parseShareExpiry('90m'), '90m')
  assert.equal(parseShareExpiry(' 2 H '), '120m')
  assert.equal(parseShareExpiry('1m'), '1m')
  assert.equal(parseShareExpiry('24h'), '1440m')
  assert.equal(parseShareExpiry('1440m'), '1440m')
})

test('rejects invalid custom expiry and values outside the share lifetime', () => {
  for (const input of ['', '0h', '-5m', '1.5h', '1h30m', '10', '30s', '25h', '1441m']) {
    assert.equal(parseShareExpiry(input), undefined, input)
  }
})
