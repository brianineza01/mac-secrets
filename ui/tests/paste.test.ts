import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  buildDecisionLists, decideAll, hasLowercase, looksLikeEnvPaste, savableCount, summarize, toggleUppercase, uppercaseAll, undecidedKeys,
  type ImportRow,
} from '../src/paste.ts'

const row = (key: string, status: ImportRow['status'], written = key): ImportRow => ({ line: 1, key, written, status, length: 3, decision: '' })
const rows = [row('A', 'new'), row('B', 'update'), row('C', 'update'), row('D', 'duplicate'), row('E', 'error', '')]

test('detects an env paste by its equals sign', () => {
  assert.equal(looksLikeEnvPaste('API_KEY=abc'), true)
  assert.equal(looksLikeEnvPaste('API_KEY'), false)
  assert.equal(looksLikeEnvPaste('export AWS_REGION="eu-west-1"'), true)
  assert.equal(looksLikeEnvPaste('$Env:AWS_REGION="eu-west-1"'), true)
  assert.equal(looksLikeEnvPaste('setx AWS_REGION eu-west-1'), true)
  assert.equal(looksLikeEnvPaste('set -gx AWS_REGION eu-west-1'), true)
  assert.equal(looksLikeEnvPaste('[default]\naws_access_key_id = AKIA'), true)
  assert.equal(looksLikeEnvPaste('==abc'), false)
  assert.equal(looksLikeEnvPaste('https://x.test/?a'), false)
  assert.equal(hasLowercase('region'), true)
  assert.equal(hasLowercase('AWS_REGION_1'), false)
})

test('paste updates every existing key until one is skipped', () => {
  assert.deepEqual(buildDecisionLists(rows, {}, 'update'), { update: ['B', 'C'], skip: [] })
  assert.deepEqual(buildDecisionLists(rows, { C: 'skip' }, 'update'), { update: ['B'], skip: ['C'] })
  assert.deepEqual(buildDecisionLists(rows, decideAll(rows, 'skip'), 'update'), { update: [], skip: ['B', 'C'] })
})

test('import leaves existing keys undecided until chosen', () => {
  assert.deepEqual(undecidedKeys(rows, {}, ''), ['B', 'C'])
  assert.deepEqual(undecidedKeys(rows, { B: 'update' }, ''), ['C'])
  assert.deepEqual(buildDecisionLists(rows, { B: 'update' }, ''), { update: ['B'], skip: [] })
  assert.deepEqual(undecidedKeys(rows, decideAll(rows, 'update'), ''), [])
})

test('counts new keys and updates that are not skipped', () => {
  assert.equal(savableCount(rows, {}, 'update'), 3)
  assert.equal(savableCount(rows, { B: 'skip', C: 'skip' }, 'update'), 1)
  assert.equal(savableCount(rows, {}, ''), 1)
})

test('uppercase toggles per written name and skips errors and duplicates', () => {
  assert.deepEqual(toggleUppercase([], 'region'), ['region'])
  assert.deepEqual(toggleUppercase(['region'], 'region'), [])
  const lower = [row('REGION', 'new', 'region'), row('X', 'duplicate', 'x'), row('', 'error', 'bad key'), row('OK', 'new')]
  assert.deepEqual(uppercaseAll(lower, ['kept']), ['kept', 'region'])
})

test('summary lists updated names and skipped count', () => {
  assert.equal(summarize({ added: ['A'], updated: [], skipped: [] }), 'Added 1 · Updated 0')
  assert.equal(summarize({ added: ['A', 'B'], updated: ['C', 'D'], skipped: ['E'] }), 'Added 2 · Updated 2 (C, D) · Skipped 1')
  assert.equal(summarize({ added: [], updated: ['1', '2', '3', '4', '5', '6', '7'], skipped: [] }), 'Added 0 · Updated 7 (1, 2, 3, 4, 5, +2 more)')
})

test('a decision follows the row when it is uppercased', () => {
  const before = [row('foo', 'update', 'foo')]
  const after = [row('FOO', 'update', 'foo')]
  const decisions = { foo: 'skip' as const }
  assert.deepEqual(buildDecisionLists(before, decisions, 'update'), { update: [], skip: ['foo'] })
  assert.deepEqual(buildDecisionLists(after, decisions, 'update'), { update: [], skip: ['FOO'] })
})
