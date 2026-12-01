import { Button } from '@ui-sdk/react/button'
import { Field, FieldLabel } from '@ui-sdk/react/field'
import { Input } from '@ui-sdk/react/input'
import { useEffect, useRef, useState } from 'react'
import type { FormEvent } from 'react'
import { claimToken, deriveKeys, openBlob } from './crypto'
import type { Payload } from './crypto'

type Meta = {
  password: boolean
  expires_at: string
  attempts_left: number
  claimed: boolean
}

type ShareState =
  | { kind: 'loading' | 'incomplete' | 'gone' | 'destroyed' | 'unreadable' }
  | { kind: 'ready'; meta: Meta }
  | { kind: 'revealed'; payload: Payload; value: string; binary: boolean }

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

function postClaim(endpoint: string, claim: string, keepalive = false) {
  return fetch(endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ claim }),
    credentials: 'omit',
    redirect: 'error',
    keepalive,
    signal: AbortSignal.timeout(15000),
  })
}

function decodeValue(base64: string) {
  const bytes = Uint8Array.from(atob(base64), (char) => char.charCodeAt(0))
  try {
    return { value: new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes), binary: false }
  } catch {
    return { value: base64, binary: true }
  }
}

export function ShareApp({ id, linkKey }: { id: string; linkKey: string | null }) {
  const [state, setState] = useState<ShareState>({ kind: linkKey ? 'loading' : 'incomplete' })
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [wrongPassword, setWrongPassword] = useState(false)
  const [shown, setShown] = useState(false)
  const [copyStatus, setCopyStatus] = useState('')
  const inFlight = useRef(false)
  const passwordInput = useRef<HTMLInputElement>(null)
  const heading = useRef<HTMLHeadingElement>(null)
  const base = '/' + encodeURIComponent(id)

  useEffect(() => {
    if (!linkKey) return

    let active = true
    fetch(base + '/meta', {
      credentials: 'omit',
      redirect: 'error',
      signal: AbortSignal.timeout(15000),
    }).then(async (response) => {
      if (!response.ok) throw new Error('Share unavailable')
      const meta: Meta = await response.json()
      if (active) setState({ kind: 'ready', meta })
    }).catch(() => {
      if (active) setState({ kind: 'gone' })
    })
    return () => { active = false }
  }, [base, linkKey])

  useEffect(() => {
    if (state.kind !== 'loading') heading.current?.focus()
  }, [state.kind])

  useEffect(() => {
    if (wrongPassword) {
      passwordInput.current?.focus()
      passwordInput.current?.select()
    }
  }, [wrongPassword])

  async function reveal(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!linkKey || state.kind !== 'ready' || inFlight.current) return

    const { meta } = state
    const password = passwordInput.current?.value ?? ''
    if (meta.password && password === '') return

    inFlight.current = true
    setBusy(true)
    setError('')
    setWrongPassword(false)

    try {
      const keys = await deriveKeys(id, linkKey, password)
      const claim = claimToken(keys.claim)
      let response: Response
      try {
        response = await postClaim(base + '/claim', claim)
      } catch {
        setState({ kind: 'gone' })
        return
      }

      if (response.status === 403) {
        const { attempts_left: left } = await response.json()
        if (typeof left !== 'number') {
          setState({ kind: 'gone' })
        } else if (left <= 0) {
          setState({ kind: 'destroyed' })
        } else if (meta.password) {
          setState({ kind: 'ready', meta: { ...meta, attempts_left: left } })
          setWrongPassword(true)
          setError('Wrong password. ' + attemptCount(left) + '.')
        } else {
          setState({ kind: 'incomplete' })
        }
        return
      }

      if (response.status === 429) {
        setError('Too many requests. Wait a few seconds and try again.')
        return
      }
      if (!response.ok) {
        setState({ kind: 'gone' })
        return
      }

      const { blob } = await response.json()
      const payload = await openBlob(id, keys.encryption, blob)
      const decoded = decodeValue(payload.value)
      void postClaim(base + '/ack', claim, true).catch(() => {})
      setState({ kind: 'revealed', payload, ...decoded })
    } catch {
      setState({ kind: 'unreadable' })
    } finally {
      inFlight.current = false
      setBusy(false)
    }
  }

  async function copy(value: string) {
    try {
      await navigator.clipboard.writeText(value)
      setCopyStatus('Copied to clipboard.')
    } catch {
      setCopyStatus(shown
        ? 'Could not copy. Select the value to copy it manually.'
        : 'Could not copy. Show the value to copy it manually.')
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
      message = 'Ask the sender for the full link. Some apps cut off the part after #.'
      break
    case 'gone':
      title = 'This link is unavailable'
      message = 'This link has already been opened, has expired, or was cancelled.'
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
      title = state.payload.name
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
                  onValueChange={() => { setWrongPassword(false); setError('') }}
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
              {busy ? 'Revealing…' : 'Reveal secret'}
            </Button>
            <div className="share-meta">
              <Expiry timestamp={state.meta.expires_at} />
              {state.meta.password && !wrongPassword && <span>{attemptCount(state.meta.attempts_left)}</span>}
            </div>
            <span className="visually-hidden" role="status">{busy ? 'Revealing secret' : ''}</span>
          </form>
        )}

        {state.kind === 'revealed' && (
          <div className="share-result">
            {state.payload.note && <p className="share-message share-note">{state.payload.note}</p>}
            <div className="share-value">
              <p className="share-value-label">{state.binary ? 'Value (Base64)' : 'Value'}</p>
              <pre id="secret-value" data-agent-secret>
                {shown ? state.value : (
                  <>
                    <span aria-hidden="true">••••••••••••</span>
                    <span className="visually-hidden">Value hidden</span>
                  </>
                )}
              </pre>
            </div>
            <div className="share-actions">
              <Button className="share-button" aria-controls="secret-value" onClick={() => setShown((visible) => !visible)}>
                {shown ? 'Hide' : 'Show'}
              </Button>
              <Button className="share-button primary" onClick={() => copy(state.value)}>Copy</Button>
            </div>
            <p className="share-copy-status" role="status">{copyStatus}</p>
            <p className="share-closed">This link has been used and is now closed. Copy the value before leaving.</p>
          </div>
        )}
      </section>

      <footer className="share-footer">
        End-to-end encrypted: the key is in the link after #, which is never sent to the server.
      </footer>
    </main>
  )
}
