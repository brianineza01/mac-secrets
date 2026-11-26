import assert from 'node:assert/strict'
import { test } from 'node:test'
import { parseRoute, routeHref } from '../src/route.ts'

test('reads project, environment and page from the address', () => {
  assert.deepEqual(parseRoute('#/payments-api/prod/activity'), { view: 'activity', project: 'payments-api', env: 'prod' })
  assert.deepEqual(parseRoute('#/payments-api/activity'), { view: 'activity', project: 'payments-api', env: '' })
  assert.deepEqual(parseRoute('#/vault'), { view: 'vault', project: '', env: '' })
  assert.deepEqual(parseRoute('#/payments-api/prod'), { view: 'secrets', project: 'payments-api', env: 'prod' })
})

test('an empty or broken address picks no context', () => {
  assert.deepEqual(parseRoute(''), { view: 'secrets', project: '', env: '' })
  assert.deepEqual(parseRoute('#/'), { view: 'secrets', project: '', env: '' })
  assert.deepEqual(parseRoute('#/%E0%A4%A/secrets'), { view: 'secrets', project: '', env: '' })
})

test('projects named like pages stay projects', () => {
  assert.deepEqual(parseRoute('#/vault/prod/secrets'), { view: 'secrets', project: 'vault', env: 'prod' })
})

test('writes addresses that read back the same', () => {
  for (const route of [
    { view: 'secrets', project: 'my.app_1', env: 'qa-2' },
    { view: 'transfer', project: 'app', env: '' },
    { view: 'generate', project: '', env: '' },
  ] as const) {
    assert.deepEqual(parseRoute(routeHref(route)), route)
  }
  assert.equal(routeHref({ view: 'vault', project: '', env: 'stale' }), '#/vault')
})
