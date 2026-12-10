import assert from 'node:assert/strict'
import { test } from 'node:test'
import { checkSession, watchSession, type Heartbeat } from '../src/session.ts'

const respond = (status: number) => async () => new Response('{}', { status })

test('classifies heartbeat responses', async () => {
  assert.equal(await checkSession(respond(200)), 'alive')
  assert.equal(await checkSession(respond(401)), 'ended')
  assert.equal(await checkSession(respond(503)), 'unknown')
  assert.equal(await checkSession(async () => { throw new TypeError('Failed to fetch') }), 'gone')
  assert.equal(await checkSession((_, init) => new Promise((_, reject) => init?.signal?.addEventListener('abort', () => reject(init.signal?.reason))), 5), 'unknown')
})

function scripted(results: Heartbeat[]) {
  let calls = 0
  return { check: async () => results[Math.min(calls++, results.length - 1)], calls: () => calls }
}

const until = async (done: () => boolean) => {
  for (let i = 0; i < 200 && !done(); i++) await new Promise((resolve) => setTimeout(resolve, 2))
  assert.ok(done())
}

test('a rejected session ends at once', async () => {
  const script = scripted(['alive', 'ended', 'alive'])
  let ended = 0
  watchSession({ check: script.check, onEnded: () => ended++, intervalMs: 1 })
  await until(() => ended === 1)
  await new Promise((resolve) => setTimeout(resolve, 20))
  assert.equal(ended, 1)
  assert.equal(script.calls(), 2)
})

test('one failed connection is retried before the session counts as ended', async () => {
  const script = scripted(['gone', 'alive', 'gone', 'unknown', 'gone', 'gone'])
  let ended = 0
  watchSession({ check: script.check, onEnded: () => ended++, intervalMs: 1, confirmMs: 1 })
  await until(() => ended === 1)
  assert.equal(script.calls(), 6)
})

test('stopping the watch stops polling', async () => {
  const script = scripted(['alive'])
  let ended = 0
  const watch = watchSession({ check: script.check, onEnded: () => ended++, intervalMs: 1 })
  await until(() => script.calls() >= 2)
  watch.stop()
  const calls = script.calls()
  await new Promise((resolve) => setTimeout(resolve, 20))
  assert.ok(script.calls() <= calls + 1)
  assert.equal(ended, 0)
})
