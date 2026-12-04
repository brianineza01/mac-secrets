// Property tests for bugs fixed earlier in the UI. Each property is checked against generated input
// (seeded, shrinking: see helpers/prop.ts) rather than a few hand-picked examples.
import assert from 'node:assert/strict'
import { isUtf8 } from 'node:buffer'
import { readdirSync, readFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import { test } from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { receiveShare, type ImportResult, type ReceiveResult, type ReceiveSecretItem } from '../src/api.ts'
import { ReceivedBundle } from '../src/components/ReceivedBundle.tsx'
import { activeOptionCount, countPlan, DEFAULT_PARSE_OPTIONS, lineCount, planRows, type ParseOptions } from '../src/importPlan.ts'
import { bytesFromBase64, formatDotenv, isExportable, isValidEnvKey, openSecret, toBase64 } from '../src/share/crypto.ts'
import type { OpenedSecret, Payload } from '../src/share/crypto.ts'
import type { Closure } from '../src/share/payload.ts'
import { Revealed } from '../src/share/Revealed.tsx'
import {
  array, bool, bytes, choice, constant, forAll, integer, map, oneOf, record, string, uniqueArray,
  type Gen,
} from './helpers/prop.ts'

// ---------------------------------------------------------------- generators

const NAME_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-'
const ENV_START = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_'
const ENV_CHARS = ENV_START + '0123456789'

// Names the stores accept (^[A-Za-z0-9._-]+$) that content blockers love to match.
const BLOCKER_NAMES = [
  'AD_SLOT', 'AD', 'ADS', 'TRACKING_PIXEL', 'SHARE_BUTTON', 'share-button', 'BANNER_KEY', 'SOCIAL_TOKEN',
  'PROMO_CODE', 'POPUP_SECRET', 'WIDGET_ID', 'sponsor_key', 'msr-btn', 'received-secret', 'secret-value',
]

const envKey: Gen<string> = map(
  record({ head: string(ENV_START, { min: 1, max: 1 }), tail: string(ENV_CHARS, { max: 14 }) }),
  ({ head, tail }) => head + tail,
)
const anyName: Gen<string> = choice(oneOf(BLOCKER_NAMES), envKey, string(NAME_CHARS, { min: 1, max: 20 }))
const names = (min = 1, max = 8) => uniqueArray(anyName, { min, max })

const bytesOf = (values: number[]) => Uint8Array.from(values)

// Values that stress the text/binary split: plain text, multibyte text, NULs, control characters,
// stray continuation bytes, overlong forms, truncated sequences and raw noise.
const textChars = ['a', 'Z', '0', ' ', '=', '"', "'", '$', '`', '\\', '\n', '\r', '\t', 'é', 'ß', '日', '本', '😀', '\u{10ffff}', '﻿', ' ']
const validText: Gen<number[]> = map(array(oneOf(textChars), { max: 20 }), (chars) => [...new TextEncoder().encode(chars.join(''))], (b) => [...new TextDecoder().decode(bytesOf(b))])
const controlBytes: Gen<number[]> = array(oneOf([0x01, 0x07, 0x08, 0x0b, 0x0c, 0x1b, 0x7f, 0x41, 0x0a]), { max: 12 })
const invalidFragments: Gen<number[][]> = array(
  oneOf<number[]>([[0x80], [0xbf], [0xc0, 0x80], [0xc3], [0xe2, 0x82], [0xed, 0xa0, 0x80], [0xf0, 0x28, 0x8c, 0x28], [0xf8, 0x88, 0x80, 0x80, 0x80], [0xff], [0xfe, 0xfe]]),
  { max: 4 },
)
const nulBytes: Gen<number[]> = map(
  record({ before: bytes({ max: 6 }), after: bytes({ max: 6 }) }),
  ({ before, after }) => [...before, 0, ...after],
)
const secretBytes: Gen<number[]> = choice(
  constant([] as number[]),
  validText,
  controlBytes,
  nulBytes,
  bytes({ max: 40 }),
  map(record({ text: validText, bad: invalidFragments }), ({ text, bad }) => [...text, ...bad.flat()]),
)

// Plain Node oracle for "this is text": valid UTF-8 and no NUL.
const isText = (values: ArrayLike<number>) => isUtf8(bytesOf(Array.from(values))) && !Array.from(values).includes(0)

// ---------------------------------------------------------------- BUG-39

test('BUG-39: values that are invalid UTF-8 or contain NUL are binary, all others text', async () => {
  await forAll('classification', secretBytes, (values) => {
    const secret = openSecret('K', toBase64(bytesOf(values)))
    assert.equal(secret.binary, !isText(values))
    assert.equal(secret.value === undefined, secret.binary)
    assert.deepEqual([...secret.bytes], values)
  }, { runs: 600 })
})

test('BUG-39: base64 round-trips any byte string, including ones longer than the encoder chunk', async () => {
  await forAll('base64 round trip', bytes({ max: 64 }), (values) => {
    assert.deepEqual([...bytesFromBase64(toBase64(bytesOf(values)))], values)
  }, { runs: 300 })

  const long = Uint8Array.from({ length: 0x8000 * 2 + 17 }, (_, i) => (i * 31) % 256)
  assert.deepEqual([...bytesFromBase64(toBase64(long))], [...long])
})

test('BUG-39: text values decode back to the exact bytes they came from', async () => {
  await forAll('text bytes', validText, (values) => {
    const secret = openSecret('K', toBase64(bytesOf(values)))
    assert.equal(secret.binary, !isText(values))
    if (!secret.binary) assert.deepEqual([...new TextEncoder().encode(secret.value)], values)
  }, { runs: 300 })
})

const secretsGen: Gen<OpenedSecret[]> = map(
  record({ items: array(record({ name: choice(envKey, anyName), data: secretBytes }), { max: 8 }) }),
  ({ items }) => items.map(({ name, data }) => openSecret(name, toBase64(bytesOf(data)))),
)

test('BUG-39: dotenv output never contains a binary value or a key that is not an identifier', async () => {
  await forAll('dotenv export', secretsGen, (secrets) => {
    const output = formatDotenv(secrets)
    const expected = secrets.filter((secret) => !secret.binary && isValidEnvKey(secret.name))
    assert.equal(expected.every(isExportable), true)
    assert.equal(secrets.filter(isExportable).length, expected.length)
    assert.equal(output.includes('\0'), false)
    // One KEY=value entry per exportable secret, in order, whatever the value holds.
    const keys = [...output.matchAll(/^([A-Za-z_][A-Za-z0-9_]*)=(?:'[^']*'|"(?:[^"\\]|\\.)*")\n/gm)].map((match) => match[1])
    assert.deepEqual(keys, expected.map((secret) => secret.name))
    for (const secret of secrets.filter((s) => s.binary)) {
      assert.equal(formatDotenv([secret]), '')
    }
  }, { runs: 400 })
})

// ---------------------------------------------------------------- BUG-35

const receiveResult: Gen<ReceiveResult> = choice(
  map(record({ name: anyName, value: string('abcXYZ 012=\n"\'$', { max: 12 }), ack: oneOf([undefined, true, false]) }),
    ({ name, value, ack }): ReceiveResult => ({ name, saved: false, value, ...(ack === undefined ? {} : { ack_unconfirmed: ack }) })),
  map(record({ name: anyName, bin: bytes({ max: 10 }), ack: oneOf([undefined, true, false]) }),
    ({ name, bin, ack }): ReceiveResult => ({ name, saved: false, binary: true, value_base64: toBase64(bytesOf(bin)), ...(ack === undefined ? {} : { ack_unconfirmed: ack }) })),
  map(record({ saved: names(1, 5), ack: oneOf([undefined, true, false]), count: integer(1, 9) }),
    ({ saved, ack, count }): ReceiveResult => ({
      name: 'proj/env', saved: true, project: 'proj', env: 'env', count, saved_names: saved, ...(ack === undefined ? {} : { ack_unconfirmed: ack }),
    })),
  map(record({ secrets: uniqueArray(record({ name: anyName, value: string('abc', { max: 5 }) }), { min: 2, max: 5 }, (item) => item.name), ack: bool, error: string('abc ', { min: 1, max: 8 }) }),
    ({ secrets, ack, error }): ReceiveResult => ({
      name: 'proj/env', title: 'proj/env', saved: false, count: secrets.length, secrets: secrets as ReceiveSecretItem[], save_error: error, ack_unconfirmed: ack,
    })),
)

test('BUG-35: an unconfirmed closure never discards the delivered or saved result', async (t) => {
  await forAll('receive result', receiveResult, async (result) => {
    const mocked = t.mock.method(globalThis, 'fetch', async () => Response.json(result))
    try {
      const received = await receiveShare({ link: 'https://example.test/x#k', password: '', save: false })
      assert.deepEqual(received, result)
      assert.equal(received.ack_unconfirmed, result.ack_unconfirmed)
      assert.equal(received.saved, result.saved)
    } finally {
      mocked.mock.restore()
    }
  }, { runs: 200 })
})

const payloadGen: Gen<Payload> = map(
  record({ items: uniqueArray(record({ name: anyName, data: secretBytes }), { min: 2, max: 6 }, (item) => item.name), title: choice(constant(undefined), string('abc ', { min: 1, max: 6 })) }),
  ({ items, title }): Payload => ({ v: 2, title, secrets: items.map(({ name, data }) => openSecret(name, toBase64(bytesOf(data)))) }),
  ({ title, secrets }) => ({ items: secrets.map((secret) => ({ name: secret.name, data: [...secret.bytes] })), title }),
)
const closures: Closure[] = ['pending', 'closed', 'unconfirmed']
const closureNotice = /<p class="msr-closed" role="status">.*?<\/p>/

test('BUG-35: the recipient keeps every secret and reports closure uncertainty in its own notice', async () => {
  await forAll('recipient closure', payloadGen, (payload) => {
    const pages = closures.map((closure) => renderToStaticMarkup(createElement(Revealed, { payload, closure })))
    const [pending, closed, unconfirmed] = pages
    const body = pages.map((page) => page.replace(closureNotice, ''))
    // Only the notice differs between delivery states: the result itself is untouched.
    assert.equal(body[0], body[1])
    assert.equal(body[1], body[2])
    for (const page of pages) for (const secret of payload.secrets) assert.ok(page.includes(`>${secret.name}</span>`), secret.name)
    assert.notEqual(closed, unconfirmed)
    assert.match(unconfirmed, /Link closing\. Copy before leaving\./)
    assert.match(closed, /Link closed\./)
    assert.match(pending, /Closing link…/)
  }, { runs: 100 })
})

// ---------------------------------------------------------------- BUG-46

const ids = (html: string) => [...html.matchAll(/\sid="([^"]*)"/g)].map((match) => match[1])
const controls = (html: string) => [...html.matchAll(/aria-controls="([^"]*)"/g)].flatMap((match) => match[1].split(' '))

function assertWellFormedIds(html: string) {
  const present = ids(html)
  assert.equal(new Set(present).size, present.length, `duplicate ids in ${present.join(', ')}`)
  for (const target of controls(html)) assert.ok(present.includes(target), `aria-controls points at missing id ${target}`)
}

const bundleNames = names(2, 7)

test('BUG-46: bundle value ids are unique, resolve from aria-controls and do not depend on secret names', async () => {
  await forAll('recipient ids', record({ first: bundleNames, second: bundleNames }), ({ first, second }) => {
    const count = Math.min(first.length, second.length)
    const render = (list: string[]) => renderToStaticMarkup(createElement(Revealed, {
      payload: { v: 2, title: 'T', secrets: list.slice(0, count).map((name) => openSecret(name, toBase64(new Uint8Array([65])))) },
      closure: 'closed',
    }))
    const a = render(first)
    const b = render(second)
    assertWellFormedIds(a)
    assertWellFormedIds(b)
    // Renaming every secret changes no id: ids come from React's generated ones, never from a name.
    assert.deepEqual(ids(a), ids(b))
    assert.deepEqual(controls(a), controls(b))
    assert.equal(ids(a).length, count)
    // Each row's toggle controls exactly its own value.
    const perRow = [...a.matchAll(/aria-controls="([^" ]+)" aria-label="Show/g)].map((match) => match[1])
    assert.deepEqual(perRow, ids(a))
  }, { runs: 150 })
})

test('BUG-46: received-bundle value ids follow the same rules in the admin dialog', async () => {
  const items: Gen<ReceiveSecretItem[]> = map(
    record({ list: bundleNames, flip: bool }),
    ({ list, flip }) => list.map((name, index) => (flip && index % 2 ? { name, binary: true, value_base64: 'AAE=' } : { name, value: 'v' })),
  )
  await forAll('admin ids', items, (secrets) => {
    const html = renderToStaticMarkup(createElement(ReceivedBundle, { secrets }))
    assertWellFormedIds(html)
    assert.equal(ids(html).length, secrets.length)
    const renamed = secrets.map((item, index) => ({ ...item, name: `X${index}` }))
    assert.deepEqual(ids(renderToStaticMarkup(createElement(ReceivedBundle, { secrets: renamed }))), ids(html))
  }, { runs: 150 })
})

test('BUG-46: blocker-named secrets never leak into an id or class', async () => {
  const blocker = /(^|[\s_-])(ad|ads|share|social|promo|banner|popup|widget|sponsor)([\s_-]|$)/i
  await forAll('blocker names', array(oneOf(BLOCKER_NAMES), { min: 2, max: 6 }), (list) => {
    const unique = [...new Set(list)]
    if (unique.length < 2) return
    const html = renderToStaticMarkup(createElement(Revealed, {
      payload: { v: 2, secrets: unique.map((name) => openSecret(name, toBase64(new Uint8Array([65])))) }, closure: 'closed',
    }))
    for (const id of ids(html)) assert.doesNotMatch(id, blocker)
    for (const match of html.matchAll(/class="([^"]*)"/g)) assert.doesNotMatch(match[1], blocker)
  }, { runs: 100 })
})

// ---------------------------------------------------------------- BUG-45

// The patterns the Go test (TestRecipientPageAvoidsBlockerPatterns) uses, plus the neighbouring words
// the same filter lists hide.
const BLOCKED = /share-[a-z]|share[-_.][a-z0-9_-]*\.(js|css)|(social|promo|banner|popup|widget)-[a-z]/
const BLOCKER_TOKENS = ['share', 'social', 'promo', 'banner', 'popup', 'widget', 'sponsor', 'advert', 'ad', 'ads']
const asClassToken = /(?:^|[^A-Za-z0-9])(share|social|promo|banner|popup|widget|sponsor|advert|ads?)(?:[-_][A-Za-z0-9_-]*)?(?=$|[^A-Za-z0-9_-])/

const PAGE = new URL('../../internal/oneshot/page/', import.meta.url)
const pageFiles = (dir = PAGE): string[] => readdirSync(dir, { withFileTypes: true })
  .flatMap((entry) => (entry.isDirectory() ? pageFiles(new URL(entry.name + '/', dir)) : [relative(PAGE.pathname, new URL(entry.name, dir).pathname)]))

test('BUG-45: the built recipient page uses neutral asset paths and no blocker patterns', () => {
  const files = pageFiles()
  assert.ok(files.length >= 3, `expected index.html and its assets, got ${files}`)
  const index = readFileSync(new URL('index.html', PAGE), 'utf8')
  assert.match(index, /\/assets\/entry-/)
  for (const file of files) {
    assert.doesNotMatch(file, BLOCKED, file)
    if (file.endsWith('.svg')) continue
    const text = readFileSync(join(PAGE.pathname, file), 'utf8')
    assert.doesNotMatch(text, BLOCKED, file)
  }
  for (const reference of index.matchAll(/(?:src|href)="([^"]+)"/g)) assert.doesNotMatch(reference[1], BLOCKED)
})

test('BUG-45: every selector and class of the recipient page avoids blocker words', async () => {
  const css = pageFiles().filter((file) => file.endsWith('.css')).map((file) => readFileSync(join(PAGE.pathname, file), 'utf8')).join('\n')
  const selectors = [...new Set([...css.matchAll(/[.#]([A-Za-z_][A-Za-z0-9_-]*)/g)].map((match) => match[1]))]
  assert.ok(selectors.includes('msr-card'), 'the recipient stylesheet should define its own msr- classes')
  for (const selector of selectors) assert.doesNotMatch(selector, asClassToken, selector)

  const sources = ['ShareApp.tsx', 'Revealed.tsx', 'main.tsx', 'share.css'].map((file) => readFileSync(new URL(`../src/share/${file}`, import.meta.url), 'utf8')).join('\n')
  for (const match of sources.matchAll(/className=(?:"([^"]*)"|\{`([^`]*)`\})/g)) {
    for (const token of (match[1] ?? match[2]).split(/\s+/)) assert.doesNotMatch(token, asClassToken, token)
  }
  for (const match of sources.matchAll(/\bid="([^"]+)"/g)) assert.doesNotMatch(match[1], asClassToken, match[1])
  assert.doesNotMatch(readFileSync(new URL('../vite.share.config.ts', import.meta.url), 'utf8').match(/entryFileNames:\s*'([^']*)'/)?.[1] ?? 'missing', /share/)

  // Positive control: the detector really does flag the names that were hidden before.
  await forAll('detector', record({ token: oneOf(BLOCKER_TOKENS), separator: oneOf(['-', '_']), rest: string('abcdef', { min: 1, max: 6 }) }), ({ token, separator, rest }) => {
    assert.match(`${token}${separator}${rest}`, asClassToken)
    assert.match(`msr-${token}${separator}${rest}`, asClassToken)
  }, { runs: 100 })
  assert.match('share-button.js', BLOCKED)
  assert.match('social-links', BLOCKED)
})

// ---------------------------------------------------------------- import plan

const importScenario = map(
  record({
    names: uniqueArray(anyName, { max: 14 }),
    kinds: array(oneOf(['added', 'updated', 'skipped'] as const), { max: 14 }),
    skipPicks: array(integer(0, 20), { max: 14 }),
  }),
  ({ names: all, kinds, skipPicks }) => {
    const result: ImportResult = { added: [], updated: [], skipped: [], warnings: [], dry_run: true }
    all.forEach((name, index) => result[kinds[index % Math.max(1, kinds.length)] ?? 'added'].push(name))
    const everyone = [...all, 'NOT_IN_RESULT']
    const skip = new Set(skipPicks.map((pick) => everyone[pick % everyone.length]))
    return { result, skip }
  },
)

test('import plan: every name appears once, classified by what the server reported', async () => {
  await forAll('plan rows', importScenario, ({ result, skip }) => {
    const rows = planRows(result, skip)
    const total = result.added.length + result.updated.length + result.skipped.length
    assert.equal(rows.length, total)
    assert.deepEqual(rows.map((row) => row.name).sort(), [...result.added, ...result.updated, ...result.skipped].sort())
    for (const row of rows) {
      if (result.added.includes(row.name)) assert.deepEqual(row, { name: row.name, action: 'add', existing: false })
      else assert.deepEqual(row, { name: row.name, action: skip.has(row.name) ? 'skip' : 'update', existing: true })
    }
    for (let i = 1; i < rows.length; i++) assert.ok(rows[i - 1].name.localeCompare(rows[i].name) <= 0)
  }, { runs: 400 })
})

test('import plan: skipping a key changes only that key, whatever order toggles happen in', async () => {
  await forAll('skip toggles', record({ scenario: importScenario, pick: integer(0, 30) }), ({ scenario: { result, skip }, pick }) => {
    const snapshot = [...skip]
    const before = planRows(result, skip)
    const target = before.length ? before[pick % before.length].name : 'NOT_IN_RESULT'
    const toggled = new Set([...skip, target])
    const after = planRows(result, toggled)

    assert.equal(after.length, before.length)
    for (let i = 0; i < before.length; i++) {
      if (before[i].name !== target) assert.deepEqual(after[i], before[i])
      else assert.deepEqual(after[i], { name: target, action: before[i].existing ? 'skip' : 'add', existing: before[i].existing })
    }
    // Choosing overwrite again for a key that was not skipped restores the original plan.
    if (!skip.has(target)) assert.deepEqual(planRows(result, new Set([...toggled].filter((name) => name !== target))), before)
    // The plan depends on the set's contents, not on how it was built, and planning never mutates it.
    assert.deepEqual(planRows(result, new Set([...toggled].reverse())), after)
    assert.deepEqual([...skip], snapshot)
  }, { runs: 300 })
})

test('import plan: counts add up and follow the rows', async () => {
  await forAll('plan counts', importScenario, ({ result, skip }) => {
    const rows = planRows(result, skip)
    const counts = countPlan(rows)
    assert.equal(counts.add + counts.update + counts.skip, rows.length)
    assert.equal(counts.add, result.added.length)
    assert.equal(counts.update + counts.skip, result.updated.length + result.skipped.length)
    for (const action of ['add', 'update', 'skip'] as const) assert.equal(counts[action], rows.filter((row) => row.action === action).length)
    assert.equal(planRows(result, new Set()).some((row) => row.action === 'skip'), false)
    const everything = planRows(result, new Set(rows.map((row) => row.name)))
    assert.equal(countPlan(everything).update, 0)
  }, { runs: 300 })
})

test('import plan: option badges and line counts', async () => {
  const options: Gen<ParseOptions> = record({
    prefix: string('AB_', { max: 3 }), strip: string('AB_', { max: 3 }), expand: bool, skipInvalid: bool, noHint: bool,
  })
  await forAll('options', options, (value) => {
    const differing = (Object.keys(DEFAULT_PARSE_OPTIONS) as (keyof ParseOptions)[]).filter((key) => value[key] !== DEFAULT_PARSE_OPTIONS[key])
    assert.equal(activeOptionCount(value), differing.length)
    assert.equal(activeOptionCount({ ...value, ...DEFAULT_PARSE_OPTIONS }), 0)
  })
  await forAll('line count', record({ lines: array(string('KV=x#', { min: 1, max: 6 }), { max: 8 }), trailing: integer(0, 4) }), ({ lines, trailing }) => {
    assert.equal(lineCount(lines.join('\n') + '\n'.repeat(trailing)), lines.length)
  })
})
