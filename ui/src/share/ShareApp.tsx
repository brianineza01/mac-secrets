import { Button } from '@ui-sdk/react/button'
import { Field, FieldLabel } from '@ui-sdk/react/field'
import { Input } from '@ui-sdk/react/input'
import { useEffect, useRef, useState } from 'react'
import type { FormEvent } from 'react'
import { claimToken, deriveKeys, linkAuthToken, newClientId, normalizePassword, openBlob } from './crypto'
import type { Payload } from './crypto'
import { revealedTitle } from './payload'
import type { Closure } from './payload'
import { Revealed } from './Revealed'

type Meta = {
  password: boolean
  expires_at: string
  attempts_left: number
  claimed: boolean
}

type ShareState =
  | { kind: 'loading' | 'incomplete' | 'gone' | 'claimed' | 'destroyed' | 'unreadable' }
  | { kind: 'unreachable'; message: string }
  | { kind: 'ready'; meta: Meta }
  | { kind: 'revealed'; payload: Payload; closure: Closure }

type ApiFailure = { error?: string; code?: string; attempts_left?: number; burned?: boolean }

const UNREACHABLE = 'Could not reach the share. Check your connection and try again.'
const BLOCKED = 'The request did not reach the share. Try again in a moment.'

const relativeTime = new Intl.RelativeTimeFormat(undefined, { numeric: 'always' })

function formatExpiry(timestamp: string, now: number): string {
  const seconds = Math.ceil((Date.parse(timestamp) - now) / 1000)
  if (seconds <= 0) return 'Expires any moment'
  if (seconds < 60) return 'Expires ' + relativeTime.format(seconds, 'second')
  if (seconds < 3600) return 'Expires ' + relativeTime.format(Math.ceil(seconds / 60), 'minute')
  if (seconds < 86400) return 'Expires ' + relativeTime.format(Math.ceil(seconds / 3600), 'hour')
  return 'Expires ' + relativeTime.format(Math.ceil(seconds / 86400), 'day')
}

function Expiry({ timestamp }: { timestamp: string }) {
  const [now, setNow] = useState(Date.now)
  useEffect(() => {
    const interval = window.setInterval(() => setNow(Date.now()), 1000)
    return () => window.clearInterval(interval)
  }, [])

  return <time dateTime={timestamp} title={new Date(timestamp).toLocaleString()}>{formatExpiry(timestamp, now)}</time>
}

function attemptCount(count: number): string {
  return `${count} ${count === 1 ? 'attempt' : 'attempts'} left`
}

function postJson(endpoint: string, body: Record<string, string>, { keepalive = false, timeout = 15000 } = {}) {
  return fetch(endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
    credentials: 'omit',
    redirect: 'error',
    keepalive,
    signal: AbortSignal.timeout(timeout),
  })
}

// Proxies in front of the share can answer with an HTML page instead of JSON.
async function readJson<T>(response: Response): Promise<T | undefined> {
  try {
    return await response.json()
  } catch {
    return undefined
  }
}

const wait = (ms: number) => new Promise((resolve) => window.setTimeout(resolve, ms))

export function ShareApp({ id, linkKey }: { id: string; linkKey: string | null }) {
  const [state, setState] = useState<ShareState>({ kind: linkKey ? 'loading' : 'incomplete' })
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [retryable, setRetryable] = useState(false)
  const [attempt, setAttempt] = useState(0)
  const [clientId] = useState(newClientId)
  const [wrongPassword, setWrongPassword] = useState(false)
  const inFlight = useRef(false)
  const passwordInput = useRef<HTMLInputElement>(null)
  const heading = useRef<HTMLHeadingElement>(null)
  const base = '/' + encodeURIComponent(id)

  useEffect(() => {
    if (!linkKey) return

    let active = true
    const show = (next: ShareState) => { if (active) setState(next) }
    fetch(base + '/meta', {
      credentials: 'omit',
      redirect: 'error',
      cache: 'no-store',
      signal: AbortSignal.timeout(15000),
    }).then(async (response) => {
      if (response.status === 404 || response.status === 410) return show({ kind: 'gone' })
      const meta = response.ok ? await readJson<Meta>(response) : undefined
      if (!meta || typeof meta.password !== 'boolean') return show({ kind: 'unreachable', message: response.ok ? BLOCKED : UNREACHABLE })
      show(meta.claimed ? { kind: 'claimed' } : { kind: 'ready', meta })
    }).catch(() => show({ kind: 'unreachable', message: UNREACHABLE }))
    return () => { active = false }
  }, [base, linkKey, attempt])

  function retryMeta() {
    setState({ kind: 'loading' })
    setAttempt((count) => count + 1)
  }

  useEffect(() => {
    if (state.kind !== 'loading') heading.current?.focus()
  }, [state.kind])

  useEffect(() => {
    if (wrongPassword) {
      passwordInput.current?.focus()
      passwordInput.current?.select()
    }
  }, [wrongPassword])

  async function confirmClosed(lease: string, claim: string, linkAuth: string) {
    for (let tries = 0; tries < 2; tries++) {
      try {
        const response = await postJson(base + '/ack', { link_auth: linkAuth, claim, lease }, { keepalive: true, timeout: 5000 })
        if (response.ok) return true
        if (response.status >= 400 && response.status < 500) return false
      } catch {
        // Retry once, then report the closure as unconfirmed.
      }
      if (tries === 0) await wait(1000)
    }
    return false
  }

  async function reveal(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!linkKey || state.kind !== 'ready' || inFlight.current) return

    const { meta } = state
    const password = passwordInput.current?.value ?? ''
    if (meta.password && normalizePassword(password) === '') {
      setError('Enter the password from the sender.')
      passwordInput.current?.focus()
      return
    }

    inFlight.current = true
    setBusy(true)
    setError('')
    setRetryable(false)
    setWrongPassword(false)

    const transient = (message: string) => {
      setError(message)
      setRetryable(true)
    }

    try {
      const keys = await deriveKeys(id, linkKey, password)
      const claim = claimToken(keys.claim)
      const linkAuth = linkAuthToken(keys.linkAuth)
      let response: Response
      try {
        response = await postJson(base + '/claim', { link_auth: linkAuth, claim, client_id: clientId })
      } catch {
        transient(UNREACHABLE + ' You can retry for a short time.')
        return
      }

      if (!response.ok) {
        const failure = await readJson<ApiFailure>(response)
        const left = failure?.attempts_left
        if (failure?.code === 'burned' || failure?.burned || (failure?.code === 'wrong_password' && left === 0)) {
          setState({ kind: 'destroyed' })
        } else if (failure?.code === 'wrong_password') {
          const remaining = typeof left === 'number' ? left : meta.attempts_left - 1
          setState({ kind: 'ready', meta: { ...meta, attempts_left: remaining } })
          setWrongPassword(true)
          setError('Wrong password. ' + attemptCount(remaining) + '.')
        } else if (failure?.code === 'invalid_link') {
          setState({ kind: 'incomplete' })
        } else if (failure?.code === 'claimed') {
          setState({ kind: 'claimed' })
        } else if (failure?.code === 'gone' || response.status === 404 || response.status === 410) {
          setState({ kind: 'gone' })
        } else if (response.status === 429) {
          transient('Too many requests. Wait a few seconds and try again.')
        } else {
          transient(BLOCKED)
        }
        return
      }

      const body = await readJson<{ blob?: string; lease?: string }>(response)
      if (!body || typeof body.blob !== 'string' || typeof body.lease !== 'string') {
        transient(BLOCKED)
        return
      }
      const { blob, lease } = body

      const payload = await openBlob(id, keys.encryption, blob)
      setState({ kind: 'revealed', payload, closure: 'pending' })
      const closed = await confirmClosed(lease, claim, linkAuth)
      setState((current) => current.kind === 'revealed' ? { ...current, closure: closed ? 'closed' : 'unconfirmed' } : current)
    } catch {
      setState({ kind: 'unreadable' })
    } finally {
      inFlight.current = false
      setBusy(false)
    }
  }

  let title = 'One-shot share'
  let message = ''
  switch (state.kind) {
    case 'loading':
      message = 'Checking this link…'
      break
    case 'incomplete':
      title = 'This link is incomplete'
      message = 'The key in this link is missing or incorrect. Ask the sender for the full link. Some apps cut off the part after #.'
      break
    case 'gone':
      title = 'This link is unavailable'
      message = 'This link has already been opened, has expired, or was cancelled.'
      break
    case 'claimed':
      title = 'This link is being opened elsewhere'
      message = 'Another browser or device already opened this link. Ask the sender for a new link if that wasn’t you.'
      break
    case 'unreachable':
      title = 'Could not check this link'
      message = state.message
      break
    case 'destroyed':
      title = 'This share was destroyed'
      message = 'No attempts left. Ask the sender for a new link.'
      break
    case 'unreadable':
      title = 'Could not decrypt this share'
      message = 'Ask the sender for a new link.'
      break
    case 'ready':
      message = state.meta.password
        ? 'Enter the password from the sender to open this share.'
        : 'You can open this link once. Open it when you’re ready to copy the secret.'
      break
    case 'revealed':
      title = revealedTitle(state.payload)
      break
  }

  return (
    <main className="share-shell">
      <header className="share-brand">
        <img src="/favicon.svg" width="32" height="32" alt="" />
        <span>mac-secrets</span>
      </header>

      <section className="share-card" aria-labelledby="share-title">
        <h1 id="share-title" ref={heading} tabIndex={-1}>{title}</h1>
        {message && <p className="share-message" role={state.kind === 'loading' ? 'status' : undefined}>{message}</p>}

        {state.kind === 'unreachable' && (
          <div className="share-form">
            <Button className="share-button primary" onClick={retryMeta}>Retry</Button>
          </div>
        )}

        {state.kind === 'ready' && (
          <form className="share-form" onSubmit={reveal}>
            {state.meta.password && (
              <Field className="share-field" invalid={wrongPassword || undefined}>
                <FieldLabel>Password</FieldLabel>
                <Input
                  ref={passwordInput}
                  className="share-input"
                  type="password"
                  autoComplete="off"
                  spellCheck={false}
                  required
                  readOnly={busy}
                  onValueChange={() => { setWrongPassword(false); setRetryable(false); setError('') }}
                />
              </Field>
            )}
            <p className="share-error" role="alert">{error}</p>
            <Button
              className="share-button primary"
              type="submit"
              disabled={busy}
              focusableWhenDisabled
              data-agent-confirm="Open this one-shot share?"
            >
              {busy ? 'Revealing…' : retryable ? 'Retry' : 'Reveal secret'}
            </Button>
            <div className="share-meta">
              <Expiry timestamp={state.meta.expires_at} />
              {state.meta.password && !wrongPassword && <span>{attemptCount(state.meta.attempts_left)}</span>}
            </div>
            <span className="visually-hidden" role="status">{busy ? 'Revealing secret' : ''}</span>
          </form>
        )}

        {state.kind === 'revealed' && <Revealed payload={state.payload} closure={state.closure} />}
      </section>

      <footer className="share-footer">
        The decryption key stays in the URL fragment (#) and is not sent in API requests. This page is served by the
        sender’s tunnel host; for full end-to-end trust without relying on that host, open the link with{' '}
        <code>mac-secrets receive</code>.
      </footer>
    </main>
  )
}
