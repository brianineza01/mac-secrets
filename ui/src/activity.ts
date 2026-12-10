import type { HistoryEvent, Invocation } from './api.ts'

export const baseName = (path: string) => path.replace(/\/+$/, '').split('/').pop() || path

// Matched against process names, so an event started from a coding agent
// stands out. A name match is a hint, not proof.
const AGENTS = /^(claude|codex|cursor|aider|gemini|copilot|goose|opencode|amp|windsurf|cline)(\b|[-_. ]|$)/i

export function agentName(inv: Invocation | null): string {
  for (const p of inv?.parents ?? []) {
    const name = baseName(p.path)
    if (AGENTS.test(name)) return name
  }
  return ''
}

export function eventTarget(e: Pick<HistoryEvent, 'project' | 'env' | 'secret'>) {
  return [e.project, e.env, e.secret].filter(Boolean).join('/')
}

export function via(inv: Invocation | null): string {
  if (!inv) return ''
  if (inv.channel === 'web') return 'web ' + (inv.endpoint ?? '').replace(/^\w+ \/api\//, '')
  const parts = [inv.channel, inv.command]
  if (inv.exec_path) parts.push(baseName(inv.exec_path))
  return parts.filter(Boolean).join(' ')
}

export function authText(auth: HistoryEvent['auth']): string {
  switch (auth) {
    case 'prompt':
      return 'Allowed by the owner prompt (Touch ID or password)'
    case 'unlock':
      return 'Allowed by a timed unlock, without a prompt'
    case 'denied':
      return 'The owner prompt was refused or failed'
  }
  return 'No prompt needed'
}
