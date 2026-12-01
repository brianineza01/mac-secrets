import assert from 'node:assert/strict'
import { test } from 'node:test'
import { ApiError, inspectShare, receiveShare } from '../src/api.ts'

const link = 'https://example.test/share#test-fragment'

test('checks a link through the local inspect endpoint', async (t) => {
  const info = { password: true, expires_at: '2026-12-01T10:00:00Z', attempts_left: 3 }
  t.mock.method(globalThis, 'fetch', async (path, init) => {
    assert.equal(path, '/api/receive/inspect')
    assert.equal(init.method, 'POST')
    assert.deepEqual(JSON.parse(init.body), { link })
    return Response.json(info)
  })

  assert.deepEqual(await inspectShare(link), info)
})

test('receives without sending vault fields when saving is off', async (t) => {
  const result = { name: 'API_KEY', saved: false, value: 'sample value' }
  t.mock.method(globalThis, 'fetch', async (path, init) => {
    assert.equal(path, '/api/receive')
    assert.equal(init.method, 'POST')
    assert.deepEqual(JSON.parse(init.body), { link, password: '', save: false })
    return Response.json(result)
  })

  assert.deepEqual(await receiveShare({ link, password: '', save: false }), result)
})

test('preserves the value and error returned when saving a claimed share fails', async (t) => {
  const request = { link, password: 'sample password', save: true, project: 'demo', env: 'dev', name: 'NEW_KEY' } as const
  const result = { name: 'API_KEY', saved: false, value: 'sample value', note: 'sample note', save_error: 'saving failed' }
  t.mock.method(globalThis, 'fetch', async (path, init) => {
    assert.equal(path, '/api/receive')
    assert.equal(init.method, 'POST')
    assert.deepEqual(JSON.parse(init.body), request)
    return Response.json(result)
  })

  assert.deepEqual(await receiveShare(request), result)
})

test('preserves the response status and details for a wrong password', async (t) => {
  const message = 'wrong link or password (2 attempts left)'
  t.mock.method(globalThis, 'fetch', async () => Response.json({ error: message }, { status: 422 }))

  await assert.rejects(receiveShare({ link, password: 'wrong', save: false }),
    (error) => error instanceof ApiError && error.status === 422 && error.message === message)
})
