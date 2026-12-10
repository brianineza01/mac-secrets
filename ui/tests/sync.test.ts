import assert from 'node:assert/strict'
import { test } from 'node:test'
import { deviceLabel, pendingCount, syncSummary, type SyncStatus } from '../src/syncText.ts'

const base: SyncStatus = {
  enabled: true, bucket: 'vault', endpoint: 'https://acct.r2.cloudflarestorage.com',
  devices: [{ id: 'aaaa1111', name: 'MacBook Pro', this: true }],
  pending: { items: 0, events: 0, records: 0 }, conflicts: 0,
  last_check: '2026-12-10T10:00:00Z', has_master_key: true, device_id: 'aaaa1111', conflict_list: [],
}
const ago = () => '2 minutes ago'

test('the summary puts the problem that needs the person first', () => {
  assert.deepEqual(syncSummary(base, ago), { state: 'ok', text: 'Synced 2 minutes ago' })
  assert.deepEqual(syncSummary({ ...base, last_check: undefined }, ago), { state: 'ok', text: 'Sync on' })
  assert.deepEqual(syncSummary({ ...base, pending: { items: 1, events: 2, records: 0 } }, ago), { state: 'warn', text: '3 waiting to sync' })
  assert.deepEqual(syncSummary({ ...base, has_master_key: false, pending: { items: 1, events: 0, records: 0 } }, ago), { state: 'warn', text: 'Master key missing' })
  assert.deepEqual(syncSummary({ ...base, conflicts: 1, has_master_key: false }, ago), { state: 'warn', text: '1 sync conflict' })
  assert.deepEqual(syncSummary({ ...base, conflicts: 2, last_error: 'network is unreachable' }, ago), { state: 'error', text: 'Sync failed' })
})

test('helpers', () => {
  assert.equal(pendingCount({ ...base, pending: { items: 1, events: 2, records: 3 } }), 6)
  assert.equal(deviceLabel('', '3f9a77e1'), '3f9a')
  assert.equal(deviceLabel('Mac Studio', '3f9a77e1'), 'Mac Studio')
})
