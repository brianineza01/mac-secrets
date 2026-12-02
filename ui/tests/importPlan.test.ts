import assert from 'node:assert/strict'
import { test } from 'node:test'
import { activeOptionCount, countPlan, DEFAULT_PARSE_OPTIONS, formatLabel, lineCount, planRows } from '../src/importPlan.ts'

const result = { added: ['NEW'], updated: ['B_KEEP'], skipped: ['A_OLD'], warnings: [], dry_run: true, format: 'dotenv' }

test('existing keys default to update and follow the skip set', () => {
  assert.deepEqual(planRows(result, new Set(['A_OLD'])), [
    { name: 'A_OLD', action: 'skip', existing: true },
    { name: 'B_KEEP', action: 'update', existing: true },
    { name: 'NEW', action: 'add', existing: false },
  ])
  assert.deepEqual(planRows(result, new Set(['B_KEEP'])).map((row) => row.action), ['update', 'skip', 'add'])
})

test('new keys stay added even when named in the skip set', () => {
  assert.equal(planRows(result, new Set(['NEW'])).find((row) => row.name === 'NEW')?.action, 'add')
})

test('counts each action', () => {
  assert.deepEqual(countPlan(planRows(result, new Set(['A_OLD']))), { add: 1, update: 1, skip: 1 })
  assert.deepEqual(countPlan([]), { add: 0, update: 0, skip: 0 })
})

test('counts only parsing options that differ from their defaults', () => {
  assert.equal(activeOptionCount(DEFAULT_PARSE_OPTIONS), 0)
  assert.equal(activeOptionCount({ ...DEFAULT_PARSE_OPTIONS, prefix: 'APP_', noHint: true }), 2)
})

test('labels formats and counts lines', () => {
  assert.equal(formatLabel('tfvars-json'), 'Terraform tfvars JSON')
  assert.equal(formatLabel('mystery'), 'mystery')
  assert.equal(lineCount(''), 0)
  assert.equal(lineCount('A=1\nB=2\n\n'), 2)
})
