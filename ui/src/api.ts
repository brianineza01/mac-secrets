export type Selection = { project: string; env: string }

export type Env = {
  project: string
  name: string
  created_at: string
  secret_count: number
  unlock_ttl_seconds: number
  unlocked_until: string | null
}

export type Project = {
  name: string
  created_at: string
  environments: Env[]
  secret_count: number
}

export type Secret = {
  name: string
  hint: string
  created_at: string
  updated_at: string
  removed_at: string | null
}

export type Status = {
  db_path: string
  saved_context: Selection
  selection: Selection
  selection_error: string
  master_key_present: boolean
  auth: { Available: boolean; Biometry?: string; Detail?: string }
  secret_count: number
}

export type HistoryEvent = {
  at: string
  action: string
  project: string
  env: string
  secret: string
  detail: string
}

export type ImportResult = {
  added: string[]
  updated: string[]
  skipped: string[]
  warnings: string[]
  dry_run: boolean
}

export class ApiError extends Error {
  status: number
  constructor(message: string, status: number) {
    super(message)
    this.status = status
  }
}

let csrf = ''

const READ_PATHS = new Set(['reveal', 'copy', 'export'])
type ReadListener = (body: Record<string, unknown>) => void
const readListeners = new Set<ReadListener>()

// A first read in a timed environment unlocks it, so listeners can refresh lock state.
export function onRead(listener: ReadListener) {
  readListeners.add(listener)
  return () => {
    readListeners.delete(listener)
  }
}

export function setCsrf(token: string) {
  csrf = token
}

export async function api<T>(path: string, method = 'GET', body?: unknown): Promise<T> {
  const init: RequestInit = { method, credentials: 'same-origin', cache: 'no-store' }
  if (method !== 'GET') {
    init.headers = { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf }
    init.body = JSON.stringify(body ?? {})
  }
  const response = await fetch('/api/' + path, init)
  const result = await response.json().catch(() => ({}))
  if (!response.ok) throw new ApiError(result.error || `Request failed (${response.status})`, response.status)
  if (method === 'POST' && READ_PATHS.has(path)) readListeners.forEach((listener) => listener((body ?? {}) as Record<string, unknown>))
  return result as T
}

export const setUnlockPolicy = (sel: Selection, unlock: string) =>
  api<Env>('environments/policy', 'POST', { ...sel, unlock })

export const unlockEnvironment = (sel: Selection, length?: string) =>
  api<{ unlocked_until: string }>('environments/unlock', 'POST', length ? { ...sel, for: length } : sel)

export const lockEnvironment = (sel: Selection) =>
  api<{ locked: string[] }>('environments/lock', 'POST', sel)

export const lockAllEnvironments = () =>
  api<{ locked: string[] }>('environments/lock', 'POST', { all: true })

export const query = (params: Record<string, string | boolean | number>) =>
  new URLSearchParams(Object.entries(params).map(([k, v]) => [k, String(v)])).toString()

export const formatDate = (text: string | null | undefined) =>
  text ? new Date(text).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) : '—'

export function relativeTime(text: string | null | undefined) {
  if (!text) return '—'
  const seconds = (Date.now() - new Date(text).getTime()) / 1000
  const units: [Intl.RelativeTimeFormatUnit, number][] = [
    ['year', 31536000], ['month', 2592000], ['week', 604800], ['day', 86400], ['hour', 3600], ['minute', 60],
  ]
  const format = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' })
  for (const [unit, size] of units) {
    if (Math.abs(seconds) >= size) return format.format(-Math.round(seconds / size), unit)
  }
  return 'just now'
}

export const splitList = (text: string) => text.split(',').map((x) => x.trim()).filter(Boolean)

export type Share = {
  id: string
  project: string
  env: string
  names: string[]
  whole_env: boolean
  label: string
  origin: string
  created_at: string
  expires_at: string
  max_uses: number
  uses: number
  state: 'active' | 'used' | 'expired' | 'revoked'
  failed_attempts: number
  revoked_at: string | null
  revoke_reason: string
  pending: number
}

export type ShareRequest = {
  id: string
  share_id: string
  requester: string
  code: string
  client_ip: string
  user_agent: string
  created_at: string
  expires_at: string
  status: 'pending' | 'approved' | 'delivered' | 'denied' | 'expired' | 'canceled'
  decided_at: string | null
  delivered_at: string | null
  names: string[]
  share: Share | null
}

export type ShareList = { origin: string; shares: Share[]; pending: ShareRequest[]; recent: ShareRequest[] }

export type CreatedShare = { url: string; password: string; share: Share }

export const listShares = (all: boolean) => api<ShareList>('shares' + (all ? '?all=1' : ''))

export const createShare = (body: Selection & { names?: string[]; all?: boolean; label: string; expires: string; uses: number; public_url?: string }) =>
  api<CreatedShare>('shares', 'POST', body)

export const approveShareRequest = (id: string) => api<ShareRequest>('shares/approve', 'POST', { request_id: id })
export const denyShareRequest = (id: string) => api<{ denied: boolean }>('shares/deny', 'POST', { request_id: id })
export const revokeShare = (id: string) => api<Share>('shares/revoke', 'POST', { id })

export const shareTarget = (s: Pick<Share, 'project' | 'env' | 'names' | 'whole_env'>) =>
  s.whole_env ? `all of ${s.project}/${s.env}` : s.names.join(', ')
