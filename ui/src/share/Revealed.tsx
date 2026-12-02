import { Button } from '@ui-sdk/react/button'
import { useId, useState } from 'react'
import { CopyIcon, DownloadIcon, EyeIcon } from '../icons'
import { formatDotenv, isExportable, isValidEnvKey, toBase64 } from './crypto'
import type { OpenedSecret, Payload } from './crypto'
import { isBundle, secretCount } from './payload'
import type { Closure } from './payload'

const MASK = '••••••••••••'

const displayValue = (secret: OpenedSecret) => secret.binary ? toBase64(secret.bytes) : secret.value ?? ''

// Downloads go through a blob link, which the page's CSP allows because nothing is fetched.
function saveFile(name: string, data: BlobPart, type: string) {
  const url = URL.createObjectURL(new Blob([data], { type }))
  const link = document.createElement('a')
  link.href = url
  link.download = name
  link.click()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}

const fileSlug = (text: string) => text.replace(/[^A-Za-z0-9._-]+/g, '-').replace(/^[-.]+|-+$/g, '')

function ClosureNotice({ closure }: { closure: Closure }) {
  return (
    <p className="msr-closed" role="status">
      {closure === 'pending' && 'Closing link…'}
      {closure === 'closed' && 'Link closed. Copy before leaving.'}
      {closure === 'unconfirmed' && 'Link closing. Copy before leaving.'}
    </p>
  )
}

function useCopy() {
  const [status, setStatus] = useState('')

  async function copy(text: string, hidden: boolean) {
    try {
      await navigator.clipboard.writeText(text)
      setStatus('Copied.')
    } catch {
      setStatus(hidden
        ? 'Could not copy. Show and copy manually.'
        : 'Could not copy. Copy manually.')
    }
  }

  return { status, copy, setStatus }
}

function SingleSecret({ payload, closure }: { payload: Payload; closure: Closure }) {
  const [shown, setShown] = useState(false)
  const { status, copy } = useCopy()
  const [secret] = payload.secrets
  const value = displayValue(secret)

  return (
    <div className="msr-result">
      {payload.note && <p className="msr-note">{payload.note}</p>}
      <div className="msr-value">
        {secret.binary && <p className="msr-value-label">Base64</p>}
        <pre id="secret-value" data-agent-secret>
          {shown ? value : (
            <>
              <span aria-hidden="true">{MASK}</span>
              <span className="visually-hidden">Value hidden</span>
            </>
          )}
        </pre>
      </div>
      <div className="msr-actions">
        <Button className="msr-btn" aria-controls="secret-value" onClick={() => setShown((visible) => !visible)}>
          <EyeIcon /><span>{shown ? 'Hide' : 'Show'}</span>
        </Button>
        <Button className="msr-btn" data-variant="solid" onClick={() => copy(value, !shown)}><CopyIcon /><span>Copy</span></Button>
      </div>
      <p className="msr-copy-status" role="status">{status}</p>
      <ClosureNotice closure={closure} />
    </div>
  )
}

function SecretRow({ secret, valueId, shown, onToggle, copy }: {
  secret: OpenedSecret
  valueId: string
  shown: boolean
  onToggle: () => void
  copy: (text: string, hidden: boolean) => void
}) {
  const value = displayValue(secret)
  const [status, setStatus] = useState('')

  function download() {
    try {
      saveFile(`${fileSlug(secret.name) || 'secret'}.bin`, secret.bytes as BlobPart, 'application/octet-stream')
      setStatus('Downloaded.')
    } catch {
      setStatus('Could not download.')
    }
  }

  return (
    <li className="msr-secret">
      <div className="msr-secret-head">
        <span className="msr-secret-name">{secret.name}</span>
        {secret.binary && <span className="msr-badge">Binary</span>}
      </div>
      <pre id={valueId} className="msr-secret-value" data-agent-secret>
        {shown ? (value || '(empty)') : (
          <>
            <span aria-hidden="true">{MASK}</span>
            <span className="visually-hidden">Value hidden</span>
          </>
        )}
      </pre>
      <div className="msr-secret-actions">
        <Button className="msr-btn small" aria-controls={valueId} aria-label={`${shown ? 'Hide' : 'Show'} ${secret.name}`} onClick={onToggle}>
          <EyeIcon /><span>{shown ? 'Hide' : 'Show'}</span>
        </Button>
        <Button className="msr-btn small" aria-label={`Copy ${secret.binary ? 'Base64 of ' : ''}${secret.name}`}
          onClick={() => copy(value, !shown)}>
          <CopyIcon /><span>{secret.binary ? 'Copy Base64' : 'Copy'}</span>
        </Button>
        {secret.binary && (
          <Button className="msr-btn small" aria-label={`Download ${secret.name} as .bin`} onClick={download}><DownloadIcon /><span>Download .bin</span></Button>
        )}
      </div>
      {status && <p className="msr-copy-status" role="status">{status}</p>}
    </li>
  )
}

function Bundle({ payload, closure }: { payload: Payload; closure: Closure }) {
  const [shown, setShown] = useState<ReadonlySet<string>>(new Set())
  const { status, copy, setStatus } = useCopy()
  const idPrefix = useId()
  const { secrets } = payload
  const valueIds = secrets.map((_, index) => `${idPrefix}-v-${index}`)
  const allShown = secrets.every((secret) => shown.has(secret.name))
  const textCount = secrets.filter((secret) => !secret.binary).length
  const binaryCount = secrets.length - textCount
  const exportableCount = secrets.filter(isExportable).length
  const invalidKeys = secrets.filter((secret) => !secret.binary && !isValidEnvKey(secret.name)).map((secret) => secret.name)

  function toggle(name: string) {
    setShown((current) => {
      const next = new Set(current)
      if (!next.delete(name)) next.add(name)
      return next
    })
  }

  function downloadDotenv() {
    try {
      saveFile(`${fileSlug(payload.title ?? '') || 'secrets'}.env`, formatDotenv(secrets), 'text/plain')
      setStatus('Downloaded.')
    } catch {
      setStatus('Could not download.')
    }
  }

  return (
    <div className="msr-result">
      <p className="msr-bundle-count"><span className="msr-badge">{secretCount(secrets.length)}</span></p>
      {payload.note && <p className="msr-note">{payload.note}</p>}
      <div className="msr-toolbar">
        <Button className="msr-btn small" aria-controls={valueIds.join(' ')}
          onClick={() => setShown(allShown ? new Set() : new Set(secrets.map((secret) => secret.name)))}>
          <EyeIcon /><span>{allShown ? 'Hide all' : 'Reveal all'}</span>
        </Button>
        {exportableCount > 0 && (
          <>
            <Button className="msr-btn small" data-variant="solid" onClick={() => copy(formatDotenv(secrets), !allShown)}><CopyIcon /><span>Copy all (.env)</span></Button>
            <Button className="msr-btn small" onClick={downloadDotenv}><DownloadIcon /><span>Download .env</span></Button>
          </>
        )}
      </div>
      {binaryCount > 0 && textCount > 0 && (
        <p className="msr-hint">
          Binary secrets aren’t included in .env.
        </p>
      )}
      {invalidKeys.length > 0 && (
        <p className="msr-hint">
          Skipped in .env: {invalidKeys.join(', ')}
        </p>
      )}
      <ul className="msr-secrets">
        {secrets.map((secret, index) => (
          <SecretRow key={secret.name} secret={secret} valueId={valueIds[index]} shown={shown.has(secret.name)} onToggle={() => toggle(secret.name)} copy={copy} />
        ))}
      </ul>
      <p className="msr-copy-status" role="status">{status}</p>
      <ClosureNotice closure={closure} />
    </div>
  )
}

export function Revealed({ payload, closure }: { payload: Payload; closure: Closure }) {
  return isBundle(payload) ? <Bundle payload={payload} closure={closure} /> : <SingleSecret payload={payload} closure={closure} />
}
