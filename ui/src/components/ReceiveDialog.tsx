import { Button } from '@ui-sdk/react/button'
import { Dialog, DialogBackdrop, DialogClose, DialogContent, DialogDescription, DialogTitle } from '@ui-sdk/react/dialog'
import { Field, FieldError, FieldLabel } from '@ui-sdk/react/field'
import { Input } from '@ui-sdk/react/input'
import { Switch, SwitchThumb } from '@ui-sdk/react/switch'
import { toast } from '@ui-sdk/react/toast'
import { useEffect, useId, useRef, useState, type FormEvent } from 'react'
import { ApiError, formatDate, inspectShare, receiveShare, type ReceiveInfo, type ReceiveResult, type Selection } from '../api'
import { CheckIcon, CopyIcon, DownloadIcon, EyeIcon, SpinnerIcon, XIcon } from '../icons'
import { errorMessage } from '../vault'

type ReceiveError = {
  field: 'link' | 'password' | 'name' | 'receive' | 'unavailable'
  message: string
}

function receiveMessage(error: unknown) {
  if (error instanceof ApiError && error.status === 410) {
    return 'This link has already been opened, has expired, or was canceled. Ask the sender for a new link.'
  }
  return errorMessage(error)
}

export function ReceiveDialog({ target, onClose, onSaved, finalFocus }: {
  target?: Selection
  onClose: () => void
  onSaved: () => Promise<void>
  finalFocus: () => HTMLElement | null
}) {
  const [link, setLink] = useState('')
  const [info, setInfo] = useState<ReceiveInfo>()
  const [password, setPassword] = useState('')
  const [save, setSave] = useState(Boolean(target))
  const [name, setName] = useState('')
  const [result, setResult] = useState<ReceiveResult>()
  const [error, setError] = useState<ReceiveError>()
  const [busy, setBusy] = useState(false)
  const pending = useRef(false)
  const linkInput = useRef<HTMLInputElement>(null)
  const passwordInput = useRef<HTMLInputElement>(null)
  const nameInput = useRef<HTMLInputElement>(null)
  const linkInfo = useRef<HTMLParagraphElement>(null)
  const title = useRef<HTMLHeadingElement>(null)
  const step = result ? 'result' : info ? 'review' : 'link'
  const needsPassword = info?.password
  const busyLabel = info ? 'Receiving secret…' : 'Checking link…'

  useEffect(() => {
    if (step === 'result') title.current?.focus()
    if (step === 'review') {
      if (needsPassword) passwordInput.current?.focus()
      else linkInfo.current?.focus()
    }
  }, [step, needsPassword])

  function changeLink() {
    setInfo(undefined)
    setPassword('')
    setError(undefined)
    requestAnimationFrame(() => linkInput.current?.focus())
  }

  function handleReceiveError(error: unknown) {
    const message = receiveMessage(error)
    const status = error instanceof ApiError ? error.status : undefined
    if (status === 409) {
      setError({ field: 'name', message: `${message}. The link is still available.` })
      nameInput.current?.focus()
    } else if (status === 422) {
      const attemptsLeft = /\b(\d+) attempts? left\b/i.exec(message)
      const destroyed = /\bshare is destroyed\b/i.test(message) || attemptsLeft?.[1] === '0'
      if (attemptsLeft || destroyed) {
        setInfo((current) => current && { ...current, attempts_left: destroyed ? 0 : Number(attemptsLeft?.[1]) })
      }
      setError({ field: destroyed ? 'unavailable' : needsPassword ? 'password' : 'receive', message })
      setPassword('')
      passwordInput.current?.focus()
    } else {
      setError({ field: status === 410 ? 'unavailable' : 'receive', message })
    }
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const fullLink = link.trim()
    if (pending.current || !fullLink || error?.field === 'unavailable') return

    pending.current = true
    setBusy(true)
    setError(undefined)
    try {
      if (!info) {
        setInfo(await inspectShare(fullLink))
        return
      }
      const request = { link: fullLink, password: info.password ? password : '' }
      const received = await receiveShare(save && target
        ? { ...request, ...target, save: true, name: name || undefined }
        : { ...request, save: false })
      setResult(received)
      setLink('')
      setPassword('')
      if (received.saved) void onSaved().catch((error) => toast.error(errorMessage(error)))
    } catch (error) {
      if (info) handleReceiveError(error)
      else {
        setError({ field: 'link', message: receiveMessage(error) })
        linkInput.current?.focus()
      }
    } finally {
      pending.current = false
      setBusy(false)
    }
  }

  return (
    <Dialog open onOpenChange={(open, details) => {
      if (open) return
      if (pending.current) details.cancel()
      else onClose()
    }}>
      <DialogBackdrop />
      <DialogContent className="form-dialog wide receive-dialog" initialFocus=".receive-link-input" finalFocus={finalFocus}>
        <header className="dialog-head">
          <span className="dialog-icon">{result?.saved ? <CheckIcon /> : <DownloadIcon />}</span>
          <div>
            <DialogTitle ref={title} tabIndex={-1}>
              {result ? <>{result.saved ? 'Saved' : 'Received'} <span className="mono">{result.name}</span></> : 'Receive a link'}
            </DialogTitle>
            <DialogDescription>
              {result
                ? result.saved ? <>Stored in <strong>{result.project}/{result.env}</strong>.</> : 'Copy the secret before closing this dialog.'
                : 'mac-secrets decrypts the secret on this Mac.'}
            </DialogDescription>
          </div>
        </header>

        {result ? (
          <ReceivedSecret result={result} />
        ) : (
          <form className="stack" onSubmit={submit} autoComplete="off">
            {!info ? (
              <Field invalid={error?.field === 'link' || undefined}>
                <FieldLabel>Share link</FieldLabel>
                <Input
                  ref={linkInput}
                  className="mono receive-link-input"
                  placeholder="Paste the full link"
                  value={link}
                  onValueChange={(next) => { setLink(next); setError(undefined) }}
                  readOnly={busy}
                  inputMode="url"
                  spellCheck={false}
                  autoCapitalize="none"
                  data-agent-secret
                  required
                />
                {error?.field === 'link' && <FieldError match className="form-error">{error.message}</FieldError>}
              </Field>
            ) : (
              <>
                <p className="receive-link-info" ref={linkInfo} tabIndex={-1}>
                  {info.password ? 'Password required.' : 'No password required.'}{' '}
                  Expires <time dateTime={info.expires_at}>{formatDate(info.expires_at)}</time>.
                  {info.password && <> {info.attempts_left} {info.attempts_left === 1 ? 'attempt' : 'attempts'} left.</>}
                </p>
                {info.password && (
                  <Field invalid={error?.field === 'password' || undefined}>
                    <FieldLabel>Password</FieldLabel>
                    <Input
                      ref={passwordInput}
                      type="password"
                      autoComplete="off"
                      value={password}
                      onValueChange={(next) => {
                        setPassword(next)
                        if (error?.field === 'password') setError(undefined)
                      }}
                      spellCheck={false}
                      readOnly={busy || error?.field === 'unavailable'}
                      data-agent-secret
                      required
                    />
                    {error?.field === 'password' && <FieldError match className="form-error">{error.message}</FieldError>}
                  </Field>
                )}
                {target ? (
                  <Field className="dialog-switch-field">
                    <FieldLabel>Save to {target.project}/{target.env}</FieldLabel>
                    <Switch checked={save} readOnly={busy} onCheckedChange={(next) => {
                      setSave(next)
                      if (error?.field === 'name') setError(undefined)
                    }}><SwitchThumb /></Switch>
                  </Field>
                ) : (
                  <p className="note">Select a project and environment before opening this dialog to save to the vault.</p>
                )}
                {save && target && (
                  <Field invalid={error?.field === 'name' || undefined}>
                    <FieldLabel>Save as (optional)</FieldLabel>
                    <Input
                      ref={nameInput}
                      className="mono"
                      placeholder="Sender’s name"
                      maxLength={256}
                      pattern={'[A-Za-z0-9._\\-]{1,256}'}
                      spellCheck={false}
                      value={name}
                      onValueChange={(next) => {
                        setName(next)
                        if (error?.field === 'name') setError(undefined)
                      }}
                      readOnly={busy}
                    />
                    <FieldError match="patternMismatch" className="form-error">Use letters, numbers, dots, underscores or hyphens.</FieldError>
                    {error?.field === 'name' && <FieldError match className="form-error">{error.message}</FieldError>}
                  </Field>
                )}
                {(error?.field === 'receive' || error?.field === 'unavailable') && <p className="form-error" role="alert">{error.message}</p>}
                {error?.field !== 'unavailable' && <p className="note">Receiving uses up the link.</p>}
              </>
            )}
            <div className="dialog-actions">
              {info && <Button onClick={changeLink} disabled={busy}>Change link</Button>}
              <DialogClose disabled={busy}>Cancel</DialogClose>
              <Button
                type="submit"
                data-variant="solid"
                disabled={busy || !link.trim() || error?.field === 'unavailable'}
                focusableWhenDisabled={busy}
                aria-busy={busy || undefined}
                data-agent-confirm={info ? 'Receive this secret and use up the link.' : undefined}
              >
                {busy && <SpinnerIcon className="spin" />}
                {busy ? busyLabel : info ? 'Receive secret' : 'Continue'}
              </Button>
            </div>
            <span className="visually-hidden" role="status">{busy ? busyLabel : ''}</span>
          </form>
        )}

        <DialogClose className="dialog-x" aria-label="Close" disabled={busy}><XIcon /></DialogClose>
      </DialogContent>
    </Dialog>
  )
}

function ReceivedSecret({ result }: { result: ReceiveResult }) {
  const [showValue, setShowValue] = useState(false)
  const valueId = useId()
  const value = result.saved ? '' : result.value ?? ''

  async function copy() {
    try {
      await navigator.clipboard.writeText(value)
      toast.warning('Copied to the browser clipboard', { description: 'This copy stays until you replace or clear it.' })
    } catch {
      toast.error('Clipboard copy failed. Show the value and copy it manually.')
    }
  }

  return (
    <div className="stack">
      {!result.saved && result.save_error && (
        <p className="form-error" role="alert">Couldn’t save the secret. The link is used up. {result.save_error}</p>
      )}
      {result.note && <p className="receive-note"><strong>Sender’s note</strong><br /><span data-agent-hidden>{result.note}</span></p>}
      {!result.saved && (
        <>
          <pre id={valueId} className="reveal-value" tabIndex={showValue ? 0 : undefined} data-agent-hidden>
            {showValue ? value : <><span aria-hidden="true">••••••••••••</span><span className="visually-hidden">Value hidden</span></>}
          </pre>
          <p className="note">The link is closed. This value is available until you close the dialog.</p>
        </>
      )}
      <div className="dialog-actions">
        {!result.saved && (
          <>
            <Button aria-controls={valueId} onClick={() => setShowValue(!showValue)}
              data-agent-confirm={showValue ? undefined : 'Show the received value in plaintext.'}>
              <EyeIcon />{showValue ? 'Hide value' : 'Show value'}
            </Button>
            <Button onClick={copy} data-agent-confirm="Copy the received value to the clipboard."><CopyIcon />Copy value</Button>
          </>
        )}
        <DialogClose data-variant="solid">Done</DialogClose>
      </div>
    </div>
  )
}
