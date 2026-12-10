import assert from 'node:assert/strict'
import { test } from 'node:test'
import { agentName, authText, eventTarget, via } from '../src/activity.ts'
import type { Invocation } from '../src/api.ts'

const cli: Invocation = {
  id: 1, channel: 'cli', user: 'brian', uid: '501', host: 'mac', command: 'run',
  exec_path: '/opt/homebrew/bin/terraform', exec_argv: ['terraform', 'plan'],
  pid: 30, parents: [
    { pid: 29, path: '/bin/zsh' },
    { pid: 28, path: '/opt/homebrew/Caskroom/claude-code/2.1.326/claude' },
    { pid: 27, path: '/Applications/T3 Code.app/Contents/MacOS/T3 Code' },
  ],
}

test('via names the channel, command and program', () => {
  assert.equal(via(cli), 'cli run terraform')
  assert.equal(via({ ...cli, exec_path: undefined, command: 'export' }), 'cli export')
  assert.equal(via({ ...cli, channel: 'web', command: 'ui', endpoint: 'POST /api/reveal' }), 'web reveal')
  assert.equal(via(null), '')
})

test('agentName finds a coding agent among the parents', () => {
  assert.equal(agentName(cli), 'claude')
  assert.equal(agentName({ ...cli, parents: [{ pid: 2, path: '/bin/zsh' }, { pid: 3, path: '/Applications/Cursor.app/Contents/MacOS/Cursor' }] }), 'Cursor')
  assert.equal(agentName({ ...cli, parents: [{ pid: 2, path: '/usr/local/bin/clauder' }, { pid: 3, path: '/bin/ampersand' }] }), '')
  assert.equal(agentName(null), '')
})

test('eventTarget and authText', () => {
  assert.equal(eventTarget({ project: 'p', env: '', secret: '' }), 'p')
  assert.equal(eventTarget({ project: 'p', env: 'e', secret: 'K' }), 'p/e/K')
  assert.match(authText('denied'), /refused/)
  assert.match(authText('unlock'), /timed unlock/)
  assert.equal(authText(''), 'No prompt needed')
})
