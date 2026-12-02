import { Button } from '@ui-sdk/react/button'
import { useState } from 'react'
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

function ClosureNotice({ closure, plural }: { closure: Closure; plural: boolean }) {
  const what = plural ? 'the values' : 'the value'
  return (
    <p className="share-closed" role="status">
      {closure === 'pending' && 'Closing this link…'}
      {closure === 'closed' && `This link has been used and is now closed. Copy ${what} before leaving.`}
      {closure === 'unconfirmed' && `${plural ? 'Secrets' : 'Secret'} revealed. Could not confirm the link was closed with the sender; it will close automatically shortly. Copy ${what} before leaving.`}
    </p>
  )
}

function useCopy() {
  const [status, setStatus] = useState('')

  async function copy(text: string, what: string, hidden: boolean) {
    try {
      await navigator.clipboard.writeText(text)
      setStatus(`Copied ${what} to clipboard.`)
    } catch {
      setStatus(hidden
        ? `Could not copy ${what}. Show it to copy it manually.`
        : `Could not copy ${what}. Select the text to copy it manually.`)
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
    <div className="share-result">
      {payload.note && <p className="share-message share-note">{payload.note}</p>}
      <div className="share-value">
        <p className="share-value-label">{secret.binary ? 'Value (Base64)' : 'Value'}</p>
        <pre id="secret-value" data-agent-secret>
          {shown ? value : (
            <>
              <span aria-hidden="true">{MASK}</span>
              <span className="visually-hidden">Value hidden</span>
            </>
          )}
        </pre>
      </div>
      <div className="share-actions">
        <Button className="share-button" aria-controls="secret-value" onClick={() => setShown((visible) => !visible)}>
          {shown ? 'Hide' : 'Show'}
        </Button>
        <Button className="share-button primary" onClick={() => copy(value, 'the value', !shown)}>Copy</Button>
      </div>
      <p className="share-copy-status" role="status">{status}</p>
      <ClosureNotice closure={closure} plural={false} />
    </div>
  )
}

function SecretRow({ secret, shown, onToggle, copy }: {
  secret: OpenedSecret
  shown: boolean
  onToggle: () => void
  copy: (text: string, what: string, hidden: boolean) => void
}) {
  const value = displayValue(secret)
  const valueId = 'secret-' + secret.name
  const [status, setStatus] = useState('')

  function download() {
    try {
      saveFile(`${fileSlug(secret.name) || 'secret'}.bin`, secret.bytes as BlobPart, 'application/octet-stream')
      setStatus('Downloaded. The file is plaintext; delete it when you are done.')
    } catch {
      setStatus('Could not download. Copy the Base64 value instead.')
    }
  }

  return (
    <li className="share-secret">
      <div className="share-secret-head">
        <span className="share-secret-name">{secret.name}</span>
        {secret.binary && <span className="share-badge">Binary · {secret.bytes.length} bytes</span>}
      </div>
      <pre id={valueId} className="share-secret-value" data-agent-secret>
        {shown ? (value || '(empty)') : (
          <>
            <span aria-hidden="true">{MASK}</span>
            <span className="visually-hidden">Value hidden</span>
          </>
        )}
      </pre>
      <div className="share-secret-actions">
        <Button className="share-button small" aria-controls={valueId} aria-label={`${shown ? 'Hide' : 'Show'} ${secret.name}`} onClick={onToggle}>
          {shown ? 'Hide' : 'Show'}
        </Button>
        <Button className="share-button small" aria-label={`Copy ${secret.binary ? 'Base64 of ' : ''}${secret.name}`}
          onClick={() => copy(value, secret.name, !shown)}>
          {secret.binary ? 'Copy Base64' : 'Copy'}
        </Button>
        {secret.binary && (
          <Button className="share-button small" aria-label={`Download ${secret.name} as .bin`} onClick={download}>Download .bin</Button>
        )}
      </div>
      {status && <p className="share-copy-status" role="status">{status}</p>}
    </li>
  )
}

function Bundle({ payload, closure }: { payload: Payload; closure: Closure }) {
  const [shown, setShown] = useState<ReadonlySet<string>>(new Set())
  const { status, copy, setStatus } = useCopy()
  const { secrets } = payload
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
      setStatus('Downloaded. The file is plaintext; delete it when you are done.')
    } catch {
      setStatus('Could not download. Copy the values instead.')
    }
  }

  return (
    <div className="share-result">
      <p className="share-bundle-count"><span className="share-badge">{secretCount(secrets.length)}</span></p>
      {payload.note && <p className="share-message share-note">{payload.note}</p>}
      <div className="share-toolbar">
        <Button className="share-button small" aria-controls={secrets.map((secret) => 'secret-' + secret.name).join(' ')}
          onClick={() => setShown(allShown ? new Set() : new Set(secrets.map((secret) => secret.name)))}>
          {allShown ? 'Hide all' : 'Reveal all'}
        </Button>
        {exportableCount > 0 && (
          <>
            <Button className="share-button small primary" onClick={() => copy(formatDotenv(secrets), 'all values as .env', !allShown)}>Copy all (.env)</Button>
            <Button className="share-button small" onClick={downloadDotenv}>Download .env</Button>
          </>
        )}
      </div>
      {binaryCount > 0 && textCount > 0 && (
        <p className="share-hint">
          {secretCount(binaryCount)} {binaryCount === 1 ? 'is' : 'are'} binary and not included in .env. Copy or download {binaryCount === 1 ? 'it' : 'them'} from the list.
        </p>
      )}
      {invalidKeys.length > 0 && (
        <p className="share-hint">
          {invalidKeys.length === 1 ? 'This name is' : 'These names are'} not valid .env keys, so {invalidKeys.length === 1 ? 'it is' : 'they are'} left out of the .env export: {invalidKeys.join(', ')}. Show or copy {invalidKeys.length === 1 ? 'it' : 'them'} from the list.
        </p>
      )}
      <ul className="share-secrets">
        {secrets.map((secret) => (
          <SecretRow key={secret.name} secret={secret} shown={shown.has(secret.name)} onToggle={() => toggle(secret.name)} copy={copy} />
        ))}
      </ul>
      <p className="share-copy-status" role="status">{status}</p>
      <ClosureNotice closure={closure} plural />
    </div>
  )
}

export function Revealed({ payload, closure }: { payload: Payload; closure: Closure }) {
  return isBundle(payload) ? <Bundle payload={payload} closure={closure} /> : <SingleSecret payload={payload} closure={closure} />
}
