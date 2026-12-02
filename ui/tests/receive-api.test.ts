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

test('keeps the code and attempts left on a wrong password', async (t) => {
  t.mock.method(globalThis, 'fetch', async () =>
    Response.json({ error: 'wrong password; 2 attempts left', code: 'wrong_password', attempts_left: 2, burned: false }, { status: 422 }))

  await assert.rejects(receiveShare({ link, password: 'wrong', save: false }), (error) =>
    error instanceof ApiError && error.status === 422 && error.code === 'wrong_password'
    && error.attemptsLeft === 2 && error.burned === false)
})

test('keeps burned and a zero attempt count when the share is destroyed', async (t) => {
  t.mock.method(globalThis, 'fetch', async () =>
    Response.json({ error: 'share destroyed', code: 'burned', attempts_left: 0, burned: true }, { status: 422 }))

  await assert.rejects(receiveShare({ link, password: 'wrong', save: false }), (error) =>
    error instanceof ApiError && error.code === 'burned' && error.attemptsLeft === 0 && error.burned === true)
})

test('reports a save failure that released the link', async (t) => {
  t.mock.method(globalThis, 'fetch', async () =>
    Response.json({ error: 'secret already exists', code: 'save_failed_released' }, { status: 409 }))

  await assert.rejects(receiveShare({ link, password: '', save: true, project: 'demo', env: 'dev' }), (error) =>
    error instanceof ApiError && error.status === 409 && error.code === 'save_failed_released'
    && error.attemptsLeft === undefined && error.burned === undefined)
})

test('leaves the structured fields unset for a plain error', async (t) => {
  t.mock.method(globalThis, 'fetch', async () => new Response('<html>Bad gateway</html>', { status: 502 }))

  await assert.rejects(receiveShare({ link, password: '', save: false }), (error) =>
    error instanceof ApiError && error.status === 502 && error.message === 'Request failed (502)'
    && error.code === undefined && error.attemptsLeft === undefined && error.burned === undefined)
})

test('returns a binary secret as Base64', async (t) => {
  const result = { name: 'CERT', saved: false, binary: true, value_base64: 'AAECAwT/' }
  t.mock.method(globalThis, 'fetch', async () => Response.json(result))

  const received = await receiveShare({ link, password: '', save: false })
  assert.deepEqual(received, result)
  assert.ok(!received.saved && received.binary === true && received.value_base64 === 'AAECAwT/' && received.value === undefined)
})

test('sends overwrite when saving over existing secrets', async (t) => {
  const request = { link, password: '', save: true, project: 'demo', env: 'dev', overwrite: true } as const
  const result = { name: 'default/prod', saved: true, project: 'demo', env: 'dev', count: 2, saved_names: ['A', 'B'] }
  t.mock.method(globalThis, 'fetch', async (_path, init) => {
    assert.deepEqual(JSON.parse(init.body), request)
    return Response.json(result)
  })

  assert.deepEqual(await receiveShare(request), result)
})

test('keeps the conflicting names when saving a bundle released the link', async (t) => {
  t.mock.method(globalThis, 'fetch', async () =>
    Response.json({ error: 'secrets already exist', code: 'save_failed_released', conflicts: ['API_KEY', 'DB_URL'] }, { status: 409 }))

  await assert.rejects(receiveShare({ link, password: '', save: true, project: 'demo', env: 'dev' }), (error) =>
    error instanceof ApiError && error.status === 409 && error.code === 'save_failed_released'
    && JSON.stringify(error.conflicts) === JSON.stringify(['API_KEY', 'DB_URL']))
})

test('ignores conflicts that are not a list of names', async (t) => {
  t.mock.method(globalThis, 'fetch', async () => Response.json({ error: 'bad', conflicts: 'API_KEY' }, { status: 409 }))

  await assert.rejects(receiveShare({ link, password: '', save: false }), (error) =>
    error instanceof ApiError && error.conflicts === undefined)
})

test('returns every secret of a revealed bundle', async (t) => {
  const result = {
    name: 'default/prod', title: 'default/prod', note: 'sample note', saved: false, count: 2,
    secrets: [{ name: 'API_KEY', value: 'sample value' }, { name: 'BINARY', binary: true, value_base64: 'AP8Q' }],
  }
  t.mock.method(globalThis, 'fetch', async () => Response.json(result))

  const received = await receiveShare({ link, password: '', save: false })
  assert.deepEqual(received, result)
  assert.equal(received.count, 2)
  assert.equal(received.secrets?.[1].value_base64, 'AP8Q')
})

test('keeps the conflicting names when an explicit save name is refused before claiming', async (t) => {
  t.mock.method(globalThis, 'fetch', async () =>
    Response.json({ error: 'secret already exists', code: 'conflict', conflicts: ['NEW_KEY'] }, { status: 409 }))

  await assert.rejects(receiveShare({ link, password: '', save: true, project: 'demo', env: 'dev', name: 'NEW_KEY' }), (error) =>
    error instanceof ApiError && error.status === 409 && error.code === 'conflict'
    && JSON.stringify(error.conflicts) === JSON.stringify(['NEW_KEY']))
})

test('reports when the sender could not confirm the link was closed', async (t) => {
  const result = { name: 'API_KEY', saved: false, value: 'sample value', ack_unconfirmed: true }
  t.mock.method(globalThis, 'fetch', async () => Response.json(result))

  const received = await receiveShare({ link, password: '', save: false })
  assert.deepEqual(received, result)
  assert.equal(received.ack_unconfirmed, true)
})
