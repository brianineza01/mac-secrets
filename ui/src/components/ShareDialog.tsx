import { Button } from '@ui-sdk/react/button'
import { Dialog, DialogBackdrop, DialogClose, DialogContent, DialogDescription, DialogTitle } from '@ui-sdk/react/dialog'
import { Field, FieldDescription, FieldLabel } from '@ui-sdk/react/field'
import { Select, SelectContent, SelectItem, SelectItemIndicator, SelectTrigger, SelectValue } from '@ui-sdk/react/select'
import { Switch, SwitchThumb } from '@ui-sdk/react/switch'
import { Textarea } from '@ui-sdk/react/textarea'
import { useEffect, useRef, useState, type FormEvent } from 'react'
import type { Selection } from '../api'
import { ClockIcon, LinkIcon, SpinnerIcon, XIcon } from '../icons'
import { CONFIRM_ON_MAC, usePrompting } from '../prompt'
import { shareOutcome, useCancelShare, useShares } from '../shares'
import { errorMessage } from '../vault'
import { PromptStatus } from './Prompt'
import { ShareChips, ShareCopy } from './ShareStatus'

const EXPIRIES = [
  { value: '5m', label: '5 minutes' },
  { value: '15m', label: '15 minutes' },
  { value: '1h', label: '1 hour' },
  { value: '24h', label: '24 hours' },
]

function ExpiryCountdown({ expiresAt }: { expiresAt: string }) {
  const expiry = new Date(expiresAt).getTime()
  const [now, setNow] = useState(() => Date.now())

  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 1000)
    return () => clearInterval(timer)
  }, [])

  const seconds = Math.max(0, Math.ceil((expiry - now) / 1000))
  const hours = Math.floor(seconds / 3600)
  const minutes = Math.floor(seconds / 60) % 60
  const clock = `${minutes}:${String(seconds % 60).padStart(2, '0')}`
  const remaining = hours ? `${hours}:${clock.padStart(5, '0')}` : clock

  return (
    <p className="share-expiry">
      <ClockIcon />
      <span>Closes in <time dateTime={expiresAt}>{remaining}</time> or once opened.</span>
    </p>
  )
}

function CopyRow({ kind, value }: { kind: 'link' | 'password'; value: string }) {
  return (
    <div className="share-copy-row">
      <code className="share-copy-value" title={value} data-agent-hidden>{value}</code>
      <ShareCopy kind={kind} value={value} />
    </div>
  )
}

export function ShareDialog({ target, onClose, finalFocus }: {
  target: Selection & { name: string }
  onClose: () => void
  finalFocus: () => HTMLElement | null
}) {
  const { shares, create, error: statusError, refresh } = useShares()
  const [id, setId] = useState<string>()
  const [expires, setExpires] = useState('15m')
  const [password, setPassword] = useState(true)
  const [note, setNote] = useState('')
  const [error, setError] = useState('')
  const [pending, setPending] = useState(false)
  const waiting = usePrompting(pending)
  const title = useRef<HTMLHeadingElement>(null)
  const share = shares.find((item) => item.id === id)
  const phase = share?.state ?? (id ? 'missing' : 'options')
  const { cancel, canceling } = useCancelShare(id)
  const noteTooLong = new TextEncoder().encode(note).length > 500
  const outcome = share?.state === 'closed' ? shareOutcome(share).message : ''
  const opening = phase === 'starting' && !canceling
  const unavailable = phase === 'missing' && !statusError
  const announcement = opening ? 'Opening a Cloudflare tunnel…' : phase === 'live' ? 'Share is live.' : outcome

  useEffect(() => {
    if (phase !== 'options') title.current?.focus()
  }, [phase])

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (pending || noteTooLong) return
    setPending(true)
    setError('')
    try {
      setId(await create({ ...target, expires, no_password: !password, note }))
      setNote('')
    } catch (error) {
      setError(errorMessage(error))
    } finally {
      setPending(false)
    }
  }

  return (
    <Dialog open onOpenChange={(open, details) => {
      if (open) return
      if (pending) details.cancel()
      else onClose()
    }}>
      <DialogBackdrop />
      <DialogContent className="form-dialog wide share-dialog" initialFocus=".share-expiry-trigger" finalFocus={finalFocus}>
        <header className="dialog-head">
          <span className="dialog-icon"><LinkIcon /></span>
          <div>
            <DialogTitle className="share-dialog-title" ref={title} tabIndex={-1}>Share <span className="mono">{target.name}</span></DialogTitle>
            <DialogDescription>{target.project}/{target.env}</DialogDescription>
          </div>
        </header>

        <span className="visually-hidden" role="status">{announcement}</span>

        {!id ? (
          <form className="stack" onSubmit={submit} autoComplete="off">
            <Field>
              <FieldLabel>Expires after</FieldLabel>
              <Select items={EXPIRIES} value={expires} onValueChange={(next) => next && setExpires(String(next))} disabled={pending}>
                <SelectTrigger className="share-expiry-trigger"><SelectValue /></SelectTrigger>
                <SelectContent>
                  {EXPIRIES.map(({ value, label }) => (
                    <SelectItem key={value} value={value}>{label}<SelectItemIndicator /></SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </Field>
            <Field className="share-password-field">
              <div>
                <FieldLabel>Require a password</FieldLabel>
                <FieldDescription>Send the password through a different channel than the link.</FieldDescription>
              </div>
              <Switch checked={password} onCheckedChange={setPassword} disabled={pending}><SwitchThumb /></Switch>
            </Field>
            <Field>
              <FieldLabel>Note to recipient (optional)</FieldLabel>
              <Textarea rows={2} maxLength={500} value={note} onValueChange={setNote} disabled={pending} data-agent-secret />
              <FieldDescription>The note is encrypted with the secret.</FieldDescription>
              {noteTooLong && <p className="form-error" role="alert">Shorten the note to 500 bytes or fewer.</p>}
            </Field>
            {error && <p className="form-error" role="alert">{error}</p>}
            <PromptStatus waiting={waiting} />
            <TrustNote />
            <div className="dialog-actions">
              <DialogClose disabled={pending}>Cancel</DialogClose>
              <Button type="submit" data-variant="solid" disabled={pending || noteTooLong} aria-busy={pending || undefined}
                data-agent-confirm={`Create a single-use sharing link for ${target.name}.`}>
                {waiting ? CONFIRM_ON_MAC : 'Create share'}
              </Button>
            </div>
          </form>
        ) : (
          <div className="stack">
            {share && <ShareChips share={share} canceling={canceling} />}
            {opening && (
              <p className="prompt-status" aria-hidden="true"><SpinnerIcon className="spin" />Opening a Cloudflare tunnel…</p>
            )}
            {share?.state === 'live' && !canceling && (
              <>
                <div className="stack tight">
                  {share.url && <CopyRow kind="link" value={share.url} />}
                  {share.password && <CopyRow kind="password" value={share.password} />}
                </div>
                {share.expires_at && <ExpiryCountdown expiresAt={share.expires_at} />}
              </>
            )}
            {(outcome || unavailable) && (
              <p className={share?.reason === 'failed' ? 'form-error' : undefined}>
                {outcome || 'This share is no longer in recent history.'}
              </p>
            )}
            {statusError && (
              <div className="row">
                <p className="form-error" role="alert">{statusError}</p>
                <Button onClick={refresh}>Retry</Button>
              </div>
            )}
            <TrustNote />
            <div className="dialog-actions">
              {share && share.state !== 'closed' && (
                <Button data-variant="destructive" onClick={cancel} disabled={canceling}
                  data-agent-confirm="Close this share so the recipient can no longer open it.">Cancel share</Button>
              )}
              <DialogClose>Done</DialogClose>
            </div>
          </div>
        )}

        <DialogClose className="dialog-x" aria-label="Close" disabled={pending}><XIcon /></DialogClose>
      </DialogContent>
    </Dialog>
  )
}

function TrustNote() {
  return (
    <p className="share-trust note">
      The recipient’s browser decrypts the secret. For sensitive secrets, they can run <code>{"mac-secrets receive '<link>'"}</code> to decrypt it locally.
    </p>
  )
}
