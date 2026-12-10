import assert from 'node:assert/strict'
import { test } from 'node:test'
import { watchInactivity } from '../src/inactivity.ts'

const wait = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms))

function setup(options: { busy?: () => boolean } = {}) {
  const target = new EventTarget()
  const log: string[] = []
  const watch = watchInactivity({
    target,
    timeoutMs: 100,
    warningMs: 100,
    onWarn: () => log.push('warn'),
    onResume: () => log.push('resume'),
    onExpire: () => log.push('expire'),
    ...options,
  })
  return { target, log, watch }
}

const pointer = (x: number) => Object.assign(new Event('pointermove'), { screenX: x, screenY: 0 })

test('warns after the timeout, then expires after the warning period', async () => {
  const { log } = setup()
  await wait(150)
  assert.deepEqual(log, ['warn'])
  await wait(150)
  assert.deepEqual(log, ['warn', 'expire'])
})

test('input resets the timer before any warning', async () => {
  const { target, log, watch } = setup()
  for (let i = 0; i < 4; i++) {
    await wait(40)
    target.dispatchEvent(new Event('keydown'))
  }
  assert.deepEqual(log, [])
  watch.stop()
})

test('input after the warning cancels the close and starts over', async () => {
  const { target, log, watch } = setup()
  await wait(150)
  target.dispatchEvent(new Event('scroll'))
  assert.deepEqual(log, ['warn', 'resume'])
  await wait(50)
  assert.deepEqual(log, ['warn', 'resume'])
  await wait(80)
  assert.deepEqual(log, ['warn', 'resume', 'warn'])
  watch.stop()
})

test('a pointermove without motion is not input', async () => {
  const { target, log, watch } = setup()
  target.dispatchEvent(pointer(10))
  await wait(150)
  target.dispatchEvent(pointer(10))
  assert.deepEqual(log, ['warn'])
  target.dispatchEvent(pointer(11))
  assert.deepEqual(log, ['warn', 'resume'])
  watch.stop()
})

test('a busy page never closes', async () => {
  let busy = true
  const { log, watch } = setup({ busy: () => busy })
  await wait(300)
  assert.deepEqual(log, [])
  busy = false
  await wait(250)
  assert.deepEqual(log, ['warn', 'expire'])
  watch.stop()
})

test('stop clears the timer and every listener', async () => {
  const { target, log, watch } = setup()
  const added: string[] = []
  const removed: string[] = []
  const tracked = new EventTarget()
  tracked.addEventListener = (type: string) => void added.push(type)
  tracked.removeEventListener = (type: string) => void removed.push(type)
  const other = watchInactivity({ target: tracked, timeoutMs: 10, onWarn: () => log.push('other'), onResume() {}, onExpire() {} })
  other.stop()
  watch.stop()
  assert.deepEqual(removed.sort(), added.sort())
  assert.ok(added.length > 0)
  target.dispatchEvent(new Event('keydown'))
  await wait(250)
  assert.deepEqual(log, [])
})
