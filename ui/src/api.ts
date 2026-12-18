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
  selection: Selection
  selection_error: string
  master_key_present: boolean
  auth: { Available: boolean; Biometry?: string; Detail?: string }
  secret_count: number
}

export type ProcessInfo = { pid: number; path: string }

export type Invocation = {
  id: number
  channel: string
  user: string
  uid: string
  host: string
  command: string
  flags?: string
  exec_path?: string
  exec_argv?: string[]
  input?: string
  output?: string
  cwd?: string
  pid?: number
  ppid?: number
  parents?: ProcessInfo[]
  tty?: string
  ssh_client?: string
  executable?: string
  version?: string
  endpoint?: string
  user_agent?: string
  web_session?: string
}

export type HistoryEvent = {
  id: number
  at: string
  action: string
  project: string
  env: string
  secret: string
  detail: string
  auth: '' | 'prompt' | 'unlock' | 'denied'
  invocation: Invocation | null
}

export type ShareStatus = Selection & {
  id: string
  name: string
  state: 'starting' | 'live' | 'closed'
  url?: string
  password?: string
  created_at: string
  expires_at?: string
  closed_at?: string
  visited: boolean
  claimed: boolean
  wrong_tries: number
  attempts: number
  names?: string[]
  count?: number
  all_env?: boolean
  reason?: 'delivered' | 'claimed' | 'expired' | 'burned' | 'revoked' | 'failed'
  error?: string
}

export type ShareTarget = { name: string } | { names: string[] } | { all: true }

export type CreateShare = Selection & ShareTarget & {
  expires?: string
  no_password?: boolean
  attempts?: number
  note?: string
}

export type ReceiveInfo = {
  password: boolean
  expires_at: string
  attempts_left: number
}

export type ReceiveRequest = {
  link: string
  password: string
} & ({ save: false } | ({ save: true; name?: string; overwrite?: boolean } & Selection))

export type ReceiveSecretItem = {
  name: string
  value?: string
  value_base64?: string
  binary?: boolean
}

export type ReceiveResult = {
  name: string
  title?: string
  note?: string
  count?: number
  saved_names?: string[]
  secrets?: ReceiveSecretItem[]
  // The secret was received (and saved, if asked), but the sender could not confirm the link was closed.
  ack_unconfirmed?: boolean
} & ({ saved: true } & Selection | {
  saved: false
  value?: string
  value_base64?: string
  binary?: boolean
  save_error?: string
})

export type SessionInfo = {
  csrf_token: string
  clear_after: string
  tab_timeout_seconds?: number
  share_tunnel?: 'cloudflared' | 'none' | (string & {})
}

export type ImportResult = {
  added: string[]
  updated: string[]
  skipped: string[]
  warnings: string[]
  dry_run: boolean
  format?: string
}

export type ApiErrorDetails = { code?: string; attemptsLeft?: number; burned?: boolean; conflicts?: string[] }

export class ApiError extends Error {
  status: number
  code?: string
  attemptsLeft?: number
  burned?: boolean
  conflicts?: string[]
  constructor(message: string, status: number, details: ApiErrorDetails = {}) {
    super(message)
    this.status = status
    this.code = details.code
    this.attemptsLeft = details.attemptsLeft
    this.burned = details.burned
    this.conflicts = details.conflicts
  }
}

let csrf = ''
let inFlight = 0

// A Touch ID sheet or a slow receive keeps a request open while the page sees no input.
export const requestsInFlight = () => inFlight

const READ_PATHS = new Set(['reveal', 'copy', 'export', 'shares'])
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

export async function api<T>(path: string, method = 'GET', body?: unknown, signal?: AbortSignal): Promise<T> {
  const init: RequestInit = { method, credentials: 'same-origin', cache: 'no-store', signal }
  if (method !== 'GET') {
    init.headers = { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf }
    init.body = JSON.stringify(body ?? {})
  }
  inFlight++
  let response: Response
  let result
  try {
    response = await fetch('/api/' + path, init)
    result = await response.json().catch(() => ({}))
  } finally {
    inFlight--
  }
  if (!response.ok) {
    throw new ApiError(result.error || `Request failed (${response.status})`, response.status, {
      code: typeof result.code === 'string' ? result.code : undefined,
      attemptsLeft: typeof result.attempts_left === 'number' ? result.attempts_left : undefined,
      burned: typeof result.burned === 'boolean' ? result.burned : undefined,
      conflicts: Array.isArray(result.conflicts) ? result.conflicts.filter((name: unknown) => typeof name === 'string') : undefined,
    })
  }
  if (method === 'POST' && READ_PATHS.has(path)) readListeners.forEach((listener) => listener((body ?? {}) as Record<string, unknown>))
  return result as T
}

// Background polling is marked so the server does not count it as activity that keeps the UI open.
export const listShares = (signal?: AbortSignal, { poll = false }: { poll?: boolean } = {}) =>
  api<ShareStatus[]>(poll ? 'shares?poll=1' : 'shares', 'GET', undefined, signal)

export const createShare = (options: CreateShare) =>
  api<ShareStatus>('shares', 'POST', options)

export const revokeShare = (id: string) =>
  api<{ ok: boolean }>('shares', 'DELETE', { id })

export const inspectShare = (link: string) =>
  api<ReceiveInfo>('receive/inspect', 'POST', { link })

export const receiveShare = (options: ReceiveRequest) =>
  api<ReceiveResult>('receive', 'POST', options)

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

export function relativeTime(text: string | null | undefined, underMinute = 'just now') {
  if (!text) return '—'
  const seconds = (Date.now() - new Date(text).getTime()) / 1000
  const units: [Intl.RelativeTimeFormatUnit, number][] = [
    ['year', 31536000], ['month', 2592000], ['week', 604800], ['day', 86400], ['hour', 3600], ['minute', 60],
  ]
  const format = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' })
  for (const [unit, size] of units) {
    if (Math.abs(seconds) >= size) return format.format(-Math.round(seconds / size), unit)
  }
  return underMinute
}

export const splitList = (text: string) => text.split(',').map((x) => x.trim()).filter(Boolean)
