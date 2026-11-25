import { createCredential, getAssertion } from './webauthn'

export type Session = { passkey: string; csrf: string; expires_at: string; idle_seconds: number }

export type RemoteEnv = {
  project: string
  name: string
  secret_count: number
  unlock_ttl_seconds: number
  unlocked_until: string | null
}

export type RemoteSecret = { name: string; hint: string; created_at: string; updated_at: string }

export class RemoteError extends Error {
  status: number
  body: Record<string, unknown>
  constructor(message: string, status: number, body: Record<string, unknown>) {
    super(message)
    this.status = status
    this.body = body
  }
}

let csrf = ''

async function call<T>(method: 'GET' | 'POST', path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = {}
  if (method === 'POST') {
    headers['Content-Type'] = 'application/json'
    if (csrf) headers['X-CSRF-Token'] = csrf
  }
  const res = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), credentials: 'same-origin' })
  const data = (await res.json().catch(() => ({}))) as Record<string, unknown>
  if (!res.ok) throw new RemoteError(typeof data.error === 'string' ? data.error : `Request failed (${res.status})`, res.status, data)
  return data as T
}

function remember(s: Session): Session {
  csrf = s.csrf
  return s
}

export async function getSession(): Promise<Session | null> {
  try {
    return remember(await call<Session>('GET', '/r/api/session'))
  } catch (error) {
    if (error instanceof RemoteError && error.status === 401) return null
    throw error
  }
}

export async function enrollPasskey(token: string): Promise<Session> {
  const start = await call<{ ceremony: string; name: string; options: unknown }>('POST', '/r/api/enroll/options', { token })
  const credential = await createCredential(start.options)
  return remember(await call<Session>('POST', '/r/api/enroll/finish', { ceremony: start.ceremony, credential }))
}

export async function signIn(): Promise<Session> {
  const start = await call<{ ceremony: string; options: unknown }>('POST', '/r/api/login/options', {})
  const credential = await getAssertion(start.options)
  return remember(await call<Session>('POST', '/r/api/login/finish', { ceremony: start.ceremony, credential }))
}

export async function signOut(): Promise<void> {
  await call('POST', '/r/api/logout', {})
  csrf = ''
}

// The server answers 401 with fresh options when a request needs a passkey
// confirmation; the same request is then retried with the assertion.
async function withPasskey<T>(path: string, body: Record<string, unknown>): Promise<T> {
  try {
    return await call<T>('POST', path, body)
  } catch (error) {
    if (!(error instanceof RemoteError) || error.status !== 401 || error.body.passkey_required !== true) throw error
    const credential = await getAssertion(error.body.options)
    return call<T>('POST', path, { ...body, ceremony: error.body.ceremony, credential })
  }
}

export const listEnvs = () => call<RemoteEnv[]>('GET', '/r/api/envs')

export const listSecrets = (env: RemoteEnv) =>
  call<RemoteSecret[]>('GET', `/r/api/secrets?project=${encodeURIComponent(env.project)}&env=${encodeURIComponent(env.name)}`)

export async function reveal(env: RemoteEnv, names: string[]): Promise<Record<string, string>> {
  const res = await withPasskey<{ values: Record<string, string> }>('/r/api/reveal', { project: env.project, env: env.name, names })
  return res.values
}

export const unlock = (env: RemoteEnv, duration = '') =>
  withPasskey<RemoteEnv>('/r/api/unlock', { project: env.project, env: env.name, duration })

export const lock = (env: RemoteEnv) => call<RemoteEnv>('POST', '/r/api/lock', { project: env.project, env: env.name })
