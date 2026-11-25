import { Button } from '@ui-sdk/react/button'
import { Field, FieldDescription, FieldLabel } from '@ui-sdk/react/field'
import { Input } from '@ui-sdk/react/input'
import { PasswordInput, PasswordInputControl, PasswordInputToggle } from '@ui-sdk/react/password-input'
import { Toggle } from '@ui-sdk/react/toggle'
import { useEffect, useRef, useState, type FormEvent } from 'react'
import { b64encode, generateRecipient, openEnvelope, type Envelope } from '../envelope'
import { shareCode, shareInfo, shareKey, shareProof } from './shareCrypto'

type Created = { request_id: string; code: string; expires_at: string; project: string; env: string; label: string; names: string[] | null }
type Secret = { name: string; value: string; encoding: 'utf8' | 'base64' }
type Payload = { v: number; project: string; env: string; label?: string; secrets: Secret[] }

type Phase =
  | { step: 'form' }
  | { step: 'waiting'; created: Created; code: string }
  | { step: 'done'; payload: Payload }
  | { step: 'closed'; title: string; detail: string }

const shareId = decodeURIComponent(location.pathname.replace(/^\/s\//, '').split('/')[0] ?? '')
const linkSecret = location.hash.replace(/^#/, '')

async function post<T>(path: string, body: unknown): Promise<T> {
  const response = await fetch(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body), cache: 'no-store', credentials: 'omit' })
  const result = await response.json().catch(() => ({}))
  if (!response.ok) throw new Error(result.error || `Request failed (${response.status})`)
  return result as T
}

const CLOSED: Record<string, { title: string; detail: string }> = {
  denied: { title: 'Request declined', detail: 'The owner declined this request. Contact them if you think this is a mistake.' },
  expired: { title: 'Request expired', detail: 'It was not approved in time. Open the link again to ask once more, if it is still valid.' },
  canceled: { title: 'Link closed', detail: 'The owner stopped sharing this link before approving your request.' },
  delivered: { title: 'Already delivered', detail: 'These values were already sent to the browser tab that asked for them.' },
}

function dotenv(secrets: Secret[]) {
  const quote = (v: string) => '"' + v.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n') + '"'
  return secrets.filter((s) => s.encoding === 'utf8').map((s) => `${s.name}=${quote(s.value)}`).join('\n') + '\n'
}

function SecretRow({ secret }: { secret: Secret }) {
  const [shown, setShown] = useState(false)
  const [copied, setCopied] = useState(false)
  async function copy() {
    await navigator.clipboard.writeText(secret.value)
    setCopied(true)
    setTimeout(() => setCopied(false), 1500)
  }
  return (
    <li className="share-secret">
      <div className="share-secret-head">
        <span className="share-secret-name">{secret.name}</span>
        <div className="share-secret-actions">
          <Toggle pressed={shown} onPressedChange={setShown} aria-label={`Show ${secret.name}`}>Show</Toggle>
          <Button onClick={copy} disabled={!navigator.clipboard}>{copied ? 'Copied' : 'Copy'}</Button>
        </div>
      </div>
      <code className="share-secret-value" data-shown={shown ? '' : undefined}>
        {shown ? secret.value : '•'.repeat(Math.min(24, Math.max(8, secret.value.length)))}
      </code>
      {secret.encoding === 'base64' && <p className="share-hint">Binary value, shown as base64.</p>}
    </li>
  )
}

function Delivered({ payload, onClear }: { payload: Payload; onClear: () => void }) {
  function download() {
    const url = URL.createObjectURL(new Blob([dotenv(payload.secrets)], { type: 'text/plain;charset=utf-8' }))
    const a = document.createElement('a')
    a.href = url
    a.download = `${payload.project}-${payload.env}.env`
    a.click()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
  }
  return (
    <>
      <header className="share-head">
        <span className="share-eyebrow">{payload.project}/{payload.env}</span>
        <h1>{payload.secrets.length === 1 ? 'Your secret' : `Your ${payload.secrets.length} secrets`}</h1>
        <p>Decrypted in this tab only. Nothing is saved: closing or reloading the page discards them, and this link won't work again.</p>
      </header>
      <ul className="share-secrets">
        {payload.secrets.map((s) => <SecretRow key={s.name} secret={s} />)}
      </ul>
      <div className="share-actions">
        <Button onClick={onClear}>Clear from page</Button>
        <Button data-variant="solid" onClick={download}>Download .env</Button>
      </div>
    </>
  )
}

export default function ShareApp() {
  const [phase, setPhase] = useState<Phase>({ step: 'form' })
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const recipient = useRef<{ privateKey: CryptoKey; publicKey: Uint8Array<ArrayBuffer>; key: Uint8Array<ArrayBuffer> } | null>(null)
  const incomplete = !shareId || linkSecret.length < 16

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const data = new FormData(event.currentTarget)
    setBusy(true)
    setError('')
    try {
      const key = await shareKey(shareId, linkSecret, String(data.get('password') ?? ''))
      const pair = await generateRecipient()
      const proof = await shareProof(key, shareId, pair.publicKey)
      const code = await shareCode(shareId, pair.publicKey)
      const created = await post<Created>(`/s/${encodeURIComponent(shareId)}/requests`, {
        public_key: b64encode(pair.publicKey),
        proof: b64encode(proof),
        name: String(data.get('name') ?? ''),
      })
      // The code is computed here, so a tampered response cannot show a different one.
      if (created.code !== code) throw new Error('The server answered with a different code. Do not continue; tell the owner.')
      recipient.current = { ...pair, key }
      setPhase({ step: 'waiting', created, code })
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
    } finally {
      setBusy(false)
    }
  }

  useEffect(() => {
    if (phase.step !== 'waiting') return
    const { created } = phase
    const controller = new AbortController()
    let stopped = false
    ;(async () => {
      while (!stopped) {
        try {
          const response = await fetch(`/s/${encodeURIComponent(shareId)}/requests/${encodeURIComponent(created.request_id)}?wait=25`, { cache: 'no-store', credentials: 'omit', signal: controller.signal })
          const result = await response.json().catch(() => ({}))
          if (!response.ok) throw new Error(result.error || `Request failed (${response.status})`)
          if (result.status === 'pending') continue
          const r = recipient.current
          if (result.envelope && r) {
            const pt = await openEnvelope(r.privateKey, r.publicKey, result.envelope as Envelope, shareInfo(shareId, created.request_id), r.key)
            const payload = JSON.parse(new TextDecoder().decode(pt)) as Payload
            recipient.current = null
            history.replaceState(null, '', location.pathname)
            setPhase({ step: 'done', payload })
          } else {
            setPhase({ step: 'closed', ...(CLOSED[result.status] ?? { title: 'Request closed', detail: `Status: ${result.status}` }) })
          }
          return
        } catch (err) {
          if (stopped) return
          setError(err instanceof Error ? err.message : String(err))
          await new Promise((resolve) => setTimeout(resolve, 3000))
        }
      }
    })()
    return () => {
      stopped = true
      controller.abort()
    }
  }, [phase])

  return (
    <main className="public-shell">
      <section className="share-card" aria-live="polite">
        {phase.step === 'form' && (
          <>
            <header className="share-head">
              <span className="share-eyebrow">mac-secrets</span>
              <h1>Someone shared secrets with you</h1>
              <p>Enter the password you were sent separately. The owner then approves your request on their Mac, and the values are decrypted here, in your browser.</p>
            </header>
            {incomplete ? (
              <p className="share-error" role="alert">This link is incomplete. Open the full link you were sent, including everything after the #.</p>
            ) : (
              <form className="share-form" onSubmit={submit} autoComplete="off">
                <Field name="name">
                  <FieldLabel>Your name</FieldLabel>
                  <Input required maxLength={60} autoFocus placeholder="Alice" />
                  <FieldDescription>Shown to the owner with your request.</FieldDescription>
                </Field>
                <Field name="password">
                  <FieldLabel>Password</FieldLabel>
                  <PasswordInput required autoComplete="off">
                    <PasswordInputControl className="mono" spellCheck={false} placeholder="XXXX-XXXX-XXXX" />
                    <PasswordInputToggle aria-label="Show password" />
                  </PasswordInput>
                </Field>
                {error && <p className="share-error" role="alert">{error}</p>}
                <Button type="submit" data-variant="solid" disabled={busy}>{busy ? 'Checking…' : 'Request access'}</Button>
              </form>
            )}
          </>
        )}

        {phase.step === 'waiting' && (
          <>
            <header className="share-head">
              <span className="share-eyebrow">{phase.created.project}/{phase.created.env}</span>
              <h1>Waiting for approval</h1>
              <p>
                The owner was notified. If they ask, read them this code so they approve the right request.
                {' '}Keep this tab open; the request expires at {new Date(phase.created.expires_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}.
              </p>
            </header>
            <div className="share-code-big" aria-label={`Code ${phase.code}`}>{phase.code}</div>
            <dl className="share-facts">
              <dt>Shares</dt>
              <dd>{phase.created.names ? phase.created.names.join(', ') : 'Every secret in the environment'}</dd>
              {phase.created.label && (<><dt>For</dt><dd>{phase.created.label}</dd></>)}
            </dl>
            <p className="share-status" role="status"><span className="share-pulse" aria-hidden="true" />Waiting…</p>
            {error && <p className="share-error" role="alert">{error} Retrying…</p>}
          </>
        )}

        {phase.step === 'done' && <Delivered payload={phase.payload} onClear={() => setPhase({ step: 'closed', title: 'Cleared', detail: 'The values were removed from this page.' })} />}

        {phase.step === 'closed' && (
          <header className="share-head">
            <span className="share-eyebrow">mac-secrets</span>
            <h1>{phase.title}</h1>
            <p>{phase.detail}</p>
          </header>
        )}
      </section>
    </main>
  )
}
