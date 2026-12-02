import { Button } from '@ui-sdk/react/button'
import { Dialog, DialogBackdrop, DialogClose, DialogContent, DialogDescription, DialogTitle } from '@ui-sdk/react/dialog'
import { Field, FieldDescription, FieldError, FieldLabel } from '@ui-sdk/react/field'
import { Input } from '@ui-sdk/react/input'
import { Select, SelectContent, SelectItem, SelectItemIndicator, SelectTrigger, SelectValue } from '@ui-sdk/react/select'
import { Switch, SwitchThumb } from '@ui-sdk/react/switch'
import { Textarea } from '@ui-sdk/react/textarea'
import { useEffect, useRef, useState, type FormEvent } from 'react'
import type { Selection } from '../api'
import { ClockIcon, LinkIcon, SpinnerIcon, XIcon } from '../icons'
import { CONFIRM_ON_MAC, usePrompting } from '../prompt'
import { parseShareExpiry } from '../share-options'
import { previewNames, shareOutcome, useCancelShare, useShares } from '../shares'
import { errorMessage, useVault } from '../vault'
import { PromptStatus } from './Prompt'
import { ShareChips, ShareCopy } from './ShareStatus'

const EXPIRIES = [
  { value: '5m', label: '5 minutes' },
  { value: '15m', label: '15 minutes' },
  { value: '1h', label: '1 hour' },
  { value: '24h', label: '24 hours' },
  { value: 'custom', label: 'Custom…' },
]

const ATTEMPTS = [1, 3, 5, 10, 20].map((count) => ({ value: String(count), label: String(count) }))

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
      <code className="share-copy-value" data-agent-hidden>{value}</code>
      <ShareCopy kind={kind} value={value} />
    </div>
  )
}

export type ShareDialogTarget = Selection & (
  | { name: string }
  | { names: string[] }
  | { all: true; count: number }
)

function describeTarget(target: ShareDialogTarget) {
  if ('names' in target) {
    const count = target.names.length
    return {
      label: `${count} secrets`,
      request: { names: target.names },
      title: <>Share {count} secrets</>,
      description: `${target.project}/${target.env}: ${previewNames(target.names)}`,
    }
  }
  if ('all' in target) {
    return {
      label: `all ${target.count} secrets in ${target.project}/${target.env}`,
      request: { all: true as const },
      title: <>Share <span className="mono">{target.project}/{target.env}</span></>,
      description: `All ${target.count} ${target.count === 1 ? 'secret' : 'secrets'} in this environment`,
    }
  }
  return {
    label: target.name,
    request: { name: target.name },
    title: <>Share <span className="mono">{target.name}</span></>,
    description: `${target.project}/${target.env}`,
  }
}

export function ShareDialog({ target, onClose, finalFocus }: {
  target: ShareDialogTarget
  onClose: () => void
  finalFocus: () => HTMLElement | null
}) {
  const { shares, create, error: statusError, refresh } = useShares()
  const { shareTunnel } = useVault()
  const [id, setId] = useState<string>()
  const [expires, setExpires] = useState('15m')
  const [customExpiry, setCustomExpiry] = useState('')
  const [password, setPassword] = useState(true)
  const [attempts, setAttempts] = useState('5')
  const [note, setNote] = useState('')
  const [error, setError] = useState('')
  const [pending, setPending] = useState(false)
  const waiting = usePrompting(pending)
  const title = useRef<HTMLHeadingElement>(null)
  const { label, request, title: heading, description } = describeTarget(target)
  const share = shares.find((item) => item.id === id)
  const phase = share?.state ?? (id ? 'missing' : 'options')
  const { cancel, canceling } = useCancelShare(id)
  const noteTooLong = new TextEncoder().encode(note).length > 500
  const duration = expires === 'custom' ? parseShareExpiry(customExpiry) : expires
  const outcome = share?.state === 'closed' ? shareOutcome(share).message : ''
  const opening = phase === 'starting' && !canceling
  const unavailable = phase === 'missing' && !statusError
  const openingText = shareTunnel === 'none' ? 'Starting local share link…' : 'Opening a Cloudflare tunnel…'
  const announcement = opening ? openingText : phase === 'live' ? 'Share is live.' : outcome

  useEffect(() => {
    if (phase !== 'options') title.current?.focus()
  }, [phase])

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (pending || noteTooLong || !duration) return
    setPending(true)
    setError('')
    try {
      setId(await create({
        project: target.project, env: target.env, ...request, expires: duration, no_password: !password, attempts: password ? Number(attempts) : undefined, note,
      }))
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
            <DialogTitle className="share-dialog-title" ref={title} tabIndex={-1}>{heading}</DialogTitle>
            <DialogDescription>{description}</DialogDescription>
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
            {expires === 'custom' && (
              <Field invalid={customExpiry && !duration ? true : undefined}>
                <FieldLabel>Custom expiry</FieldLabel>
                <Input required value={customExpiry} onValueChange={setCustomExpiry} disabled={pending} placeholder="e.g. 90m or 2h" />
                <FieldDescription>Use whole minutes (m) or hours (h), up to 24 hours.</FieldDescription>
                <FieldError match className="form-error">Enter a duration between 1 minute and 24 hours.</FieldError>
              </Field>
            )}
            <Field className="dialog-switch-field">
              <div>
                <FieldLabel>Require a password</FieldLabel>
                <FieldDescription>Send the password through a different channel than the link.</FieldDescription>
              </div>
              <Switch checked={password} onCheckedChange={setPassword} disabled={pending}><SwitchThumb /></Switch>
            </Field>
            {password && (
              <Field>
                <FieldLabel>Wrong passwords allowed</FieldLabel>
                <Select items={ATTEMPTS} value={attempts} onValueChange={(next) => next && setAttempts(String(next))} disabled={pending}>
                  <SelectTrigger><SelectValue /></SelectTrigger>
                  <SelectContent>
                    {ATTEMPTS.map(({ value, label }) => (
                      <SelectItem key={value} value={value}>{label}<SelectItemIndicator /></SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </Field>
            )}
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
              <Button type="submit" data-variant="solid" disabled={pending || noteTooLong || !duration} aria-busy={pending || undefined}
                data-agent-confirm={`Create a single-use sharing link for ${label}.`}>
                {waiting ? CONFIRM_ON_MAC : 'Create share'}
              </Button>
            </div>
          </form>
        ) : (
          <div className="stack">
            {share && <ShareChips share={share} canceling={canceling} />}
            {opening && (
              <p className="prompt-status" aria-hidden="true"><SpinnerIcon className="spin" />{openingText}</p>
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
      Anyone can open this link directly in a browser — no mac-secrets needed. Recipients who use mac-secrets can also import it with <strong>Receive a link</strong> or <code>{"mac-secrets receive '<link>'"}</code>.
    </p>
  )
}
