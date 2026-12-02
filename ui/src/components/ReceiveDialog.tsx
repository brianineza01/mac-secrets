import { Button } from '@ui-sdk/react/button'
import { Dialog, DialogBackdrop, DialogClose, DialogContent, DialogDescription, DialogTitle } from '@ui-sdk/react/dialog'
import { Field, FieldError, FieldLabel } from '@ui-sdk/react/field'
import { Checkbox, CheckboxIndicator } from '@ui-sdk/react/checkbox'
import { Input } from '@ui-sdk/react/input'
import { Switch, SwitchThumb } from '@ui-sdk/react/switch'
import { toast } from '@ui-sdk/react/toast'
import { useEffect, useId, useRef, useState, type FormEvent } from 'react'
import { ApiError, formatDate, inspectShare, receiveShare, type ReceiveInfo, type ReceiveResult, type Selection } from '../api'
import { CheckIcon, CopyIcon, DownloadIcon, EyeIcon, SpinnerIcon, XIcon } from '../icons'
import { errorMessage } from '../vault'
import { bytesFromBase64 } from '../share/crypto'
import { ReceivedBundle } from './ReceivedBundle'

type ReceiveError = {
  field: 'link' | 'password' | 'name' | 'conflict' | 'receive' | 'unavailable'
  message: string
  // The link was claimed and then released again, as opposed to the save being refused before anything was claimed.
  released?: boolean
}

const RELEASED_HINT = 'The link is still active: change the name or environment, or turn off saving, and try again.'

function receiveMessage(error: unknown) {
  if (error instanceof ApiError && error.status === 410 && !error.code) {
    return 'This link has already been opened, has expired, or was canceled. Ask the sender for a new link.'
  }
  return errorMessage(error)
}

function isTerminal(error: ApiError) {
  return error.burned === true || error.status === 410
    || error.code === 'burned' || error.code === 'gone' || error.code === 'claimed'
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
  const [overwrite, setOverwrite] = useState(false)
  const [conflicts, setConflicts] = useState<string[]>([])
  const [result, setResult] = useState<ReceiveResult>()
  const [error, setError] = useState<ReceiveError>()
  const [busy, setBusy] = useState(false)
  const [dismissBlocked, setDismissBlocked] = useState(false)
  const pending = useRef(false)
  const linkInput = useRef<HTMLInputElement>(null)
  const passwordInput = useRef<HTMLInputElement>(null)
  const nameInput = useRef<HTMLInputElement>(null)
  const linkInfo = useRef<HTMLParagraphElement>(null)
  const title = useRef<HTMLHeadingElement>(null)
  const step = result ? 'result' : info ? 'review' : 'link'
  const needsPassword = info?.password
  const unsaved = Boolean(result && !result.saved)
  const savedCount = result?.saved ? result.saved_names?.length ?? 0 : 0
  const bundleSaved = savedCount > 1
  const revealedCount = result && !result.saved ? result.secrets?.length ?? 0 : 0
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
    setOverwrite(false)
    setConflicts([])
    setError(undefined)
    requestAnimationFrame(() => linkInput.current?.focus())
  }

  function handleReceiveError(error: unknown) {
    const message = receiveMessage(error)
    const failure = error instanceof ApiError ? error : undefined

    if (failure?.status === 409 && failure.conflicts?.length && (failure.code === 'conflict' || failure.code === 'save_failed_released')) {
      setConflicts(failure.conflicts)
      setError({ field: 'conflict', message, released: failure.code === 'save_failed_released' })
    } else if (failure?.code === 'save_failed_released' || (failure && !failure.code && failure.status === 409)) {
      setError({ field: save ? 'name' : 'receive', message: `${message.replace(/[.\s]+$/, '')}. ${RELEASED_HINT}` })
      nameInput.current?.focus()
    } else if (failure && isTerminal(failure)) {
      if (failure.burned || failure.code === 'burned') setInfo((current) => current && { ...current, attempts_left: 0 })
      setError({ field: 'unavailable', message })
    } else if (failure && (failure.code === 'wrong_password' || (!failure.code && failure.status === 422 && needsPassword))) {
      const left = failure.attemptsLeft
      if (left !== undefined) setInfo((current) => current && { ...current, attempts_left: left })
      setError({ field: left === 0 ? 'unavailable' : 'password', message })
      setPassword('')
      passwordInput.current?.focus()
    } else {
      setError({ field: 'receive', message })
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
        ? { ...request, ...target, save: true, name: name || undefined, overwrite: overwrite || undefined }
        : { ...request, save: false })
      setResult(received)
      setOverwrite(false)
      setConflicts([])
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
    <Dialog
      open
      dismissible={!unsaved}
      onDismissAttempt={() => { if (unsaved) setDismissBlocked(true) }}
      onOpenChange={(open, details) => {
        if (open) return
        if (pending.current) details.cancel()
        else onClose()
      }}
    >
      <DialogBackdrop />
      <DialogContent className="form-dialog wide receive-dialog" initialFocus=".receive-link-input" finalFocus={finalFocus}>
        <header className="dialog-head">
          <span className="dialog-icon">{result?.saved ? <CheckIcon /> : <DownloadIcon />}</span>
          <div>
            <DialogTitle ref={title} tabIndex={-1}>
              {!result ? 'Receive a link'
                : bundleSaved ? `Saved ${savedCount} secrets`
                : revealedCount > 0 ? <>Received {result.title ? <span className="mono">{result.title}</span> : `${revealedCount} secrets`}</>
                : <>{result.saved ? 'Saved' : 'Received'} <span className="mono">{result.name}</span></>}
            </DialogTitle>
            <DialogDescription>
              {result
                ? result.saved ? <>Stored in <strong>{result.project}/{result.env}</strong>.</> : revealedCount > 0 ? 'Copy the secrets before closing this dialog.' : 'Copy the secret before closing this dialog.'
                : 'mac-secrets decrypts the secret on this Mac.'}
            </DialogDescription>
          </div>
        </header>

        {result ? (
          <ReceivedSecret result={result} dismissBlocked={dismissBlocked} />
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
                  onValueChange={(next) => { setLink(next); setError(undefined); setOverwrite(false); setConflicts([]) }}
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
                      if (error?.field === 'name' || error?.field === 'conflict') setError(undefined)
                      setOverwrite(false)
                      setConflicts([])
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
                        // Consent to overwrite applies to the name it was given for, not a different target.
                        setOverwrite(false)
                        setConflicts([])
                        if (error?.field === 'name' || error?.field === 'conflict') setError(undefined)
                      }}
                      readOnly={busy}
                    />
                    <FieldError match="patternMismatch" className="form-error">Use letters, numbers, dots, underscores or hyphens.</FieldError>
                    {error?.field === 'name' && <FieldError match className="form-error">{error.message}</FieldError>}
                  </Field>
                )}
                {save && target && conflicts.length > 0 && (
                  <div className="stack tight receive-conflict">
                    {error?.field === 'conflict' && (
                      <p className="form-error" role="alert">
                        {error.message.replace(/[.\s]+$/, '')}. {error.released ? 'The link is still active.' : 'Nothing was claimed yet.'}
                      </p>
                    )}
                    <p className="note">
                      Already in {target.project}/{target.env}: <span className="mono">{conflicts.join(', ')}</span>. Change the name, turn off saving, or overwrite them.
                    </p>
                    <label className="inline-switch">
                      <Checkbox checked={overwrite} onCheckedChange={(on) => setOverwrite(on === true)} disabled={busy}>
                        <CheckboxIndicator />
                      </Checkbox>
                      Overwrite existing secrets
                    </label>
                  </div>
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

        {!unsaved && <DialogClose className="dialog-x" aria-label="Close" disabled={busy}><XIcon /></DialogClose>}
      </DialogContent>
    </Dialog>
  )
}

function ReceivedSecret({ result, dismissBlocked }: { result: ReceiveResult; dismissBlocked: boolean }) {
  const [showValue, setShowValue] = useState(false)
  const valueId = useId()
  const bundle = !result.saved && (result.secrets?.length ?? 0) > 0
  const binary = !result.saved && !bundle && result.binary === true
  const value = result.saved || bundle ? '' : binary ? result.value_base64 ?? '' : result.value ?? ''
  const label = binary ? 'Base64' : 'value'
  const closure = result.ack_unconfirmed
    ? 'Could not confirm link closure with the sender; it will close automatically shortly.'
    : 'The link is closed.'

  async function copy() {
    try {
      await navigator.clipboard.writeText(value)
      toast.warning('Copied to the browser clipboard', { description: 'This copy stays until you replace or clear it.' })
    } catch {
      toast.error('Clipboard copy failed. Show the value and copy it manually.')
    }
  }

  function download() {
    try {
      const url = URL.createObjectURL(new Blob([bytesFromBase64(value) as BlobPart], { type: 'application/octet-stream' }))
      const a = document.createElement('a')
      a.href = url
      a.download = `${result.name}.bin`
      a.click()
      setTimeout(() => URL.revokeObjectURL(url), 1000)
      toast.warning(`Downloaded ${result.name}.bin`, { description: 'The file is plaintext. Delete it when you are done.' })
    } catch {
      toast.error('Could not download the secret. Copy the Base64 value instead.')
    }
  }

  return (
    <div className="stack">
      {!result.saved && result.save_error && (
        <p className="form-error" role="alert">Couldn’t save the secret. The link is used up. {result.save_error}</p>
      )}
      {result.note && <p className="receive-note"><strong>Sender’s note</strong><br /><span data-agent-hidden>{result.note}</span></p>}
      {result.saved && result.ack_unconfirmed && (
        <p className="note" role="status">Saved, but could not confirm link closure with the sender; it will close automatically shortly.</p>
      )}
      {result.saved && (result.saved_names?.length ?? 0) > 1 && (
        <ul className="saved-names" aria-label="Saved secrets">
          {result.saved_names!.map((saved) => <li key={saved} className="mono">{saved}</li>)}
        </ul>
      )}
      {!result.saved && bundle && (
        <>
          <ReceivedBundle secrets={result.secrets ?? []} />
          <p className="note">{closure} These secrets are available until you close the dialog.</p>
          <p className={dismissBlocked ? 'form-error' : 'note'} role={dismissBlocked ? 'alert' : undefined}>
            {dismissBlocked
              ? 'Press Close and discard to dismiss. These secrets cannot be recovered once dismissed.'
              : 'Escape and clicking outside won’t close this dialog, so the secrets aren’t lost by accident.'}
          </p>
        </>
      )}
      {!result.saved && !bundle && (
        <>
          {binary && (
            <p className="note">This secret is binary data, so it can’t be shown as text. Download it as a file or copy it as Base64.</p>
          )}
          <pre id={valueId} className="reveal-value" tabIndex={showValue ? 0 : undefined} data-agent-hidden>
            {showValue ? value : <><span aria-hidden="true">••••••••••••</span><span className="visually-hidden">Value hidden</span></>}
          </pre>
          <p className="note">{closure} This {binary ? 'secret' : 'value'} is available until you close the dialog.</p>
          <p className={dismissBlocked ? 'form-error' : 'note'} role={dismissBlocked ? 'alert' : undefined}>
            {dismissBlocked
              ? 'Press Close and discard to dismiss. This secret cannot be recovered once dismissed.'
              : 'Escape and clicking outside won’t close this dialog, so the secret isn’t lost by accident.'}
          </p>
        </>
      )}
      <div className="dialog-actions">
        {!result.saved && !bundle && (
          <>
            <Button aria-controls={valueId} onClick={() => setShowValue(!showValue)}
              data-agent-confirm={showValue ? undefined : 'Show the received value in plaintext.'}>
              <EyeIcon />{showValue ? 'Hide value' : 'Show value'}
            </Button>
            <Button onClick={copy} disabled={!value} data-agent-confirm="Copy the received value to the clipboard.">
              <CopyIcon />Copy {label}
            </Button>
            {binary && value && (
              <Button onClick={download} data-agent-confirm="Download the received secret as a file.">
                <DownloadIcon />Download file
              </Button>
            )}
          </>
        )}
        <DialogClose data-variant="solid">{result.saved ? 'Done' : 'Close and discard'}</DialogClose>
      </div>
    </div>
  )
}
