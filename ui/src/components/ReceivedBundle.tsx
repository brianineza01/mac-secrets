import { Button } from '@ui-sdk/react/button'
import { toast } from '@ui-sdk/react/toast'
import { useId, useState } from 'react'
import type { ReceiveSecretItem } from '../api'
import { CopyIcon, DownloadIcon, EyeIcon } from '../icons'
import { bytesFromBase64, formatDotenv, isExportable, isValidEnvKey } from '../share/crypto'

const isBinary = (item: ReceiveSecretItem) => item.binary === true
const textOf = (item: ReceiveSecretItem) => isBinary(item) ? item.value_base64 ?? '' : item.value ?? ''

async function copyText(text: string, what: string) {
  try {
    await navigator.clipboard.writeText(text)
    toast.warning(`Copied ${what} to the browser clipboard`, { description: 'This copy stays until you replace or clear it.' })
  } catch {
    toast.error('Clipboard copy failed. Show the value and copy it manually.')
  }
}

function downloadFile(name: string, data: BlobPart, type: string, description: string) {
  try {
    const url = URL.createObjectURL(new Blob([data], { type }))
    const a = document.createElement('a')
    a.href = url
    a.download = name
    a.click()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
    toast.warning(`Downloaded ${name}`, { description })
  } catch {
    toast.error('Could not download the file. Copy the values instead.')
  }
}

function downloadBinary(item: ReceiveSecretItem) {
  downloadFile(
    `${item.name}.bin`,
    bytesFromBase64(textOf(item)) as BlobPart,
    'application/octet-stream',
    'The file is plaintext. Delete it when you are done.',
  )
}

function BundleRow({ item, shown, onToggle }: {
  item: ReceiveSecretItem
  shown: boolean
  onToggle: () => void
}) {
  const valueId = useId()
  const binary = isBinary(item)
  const value = textOf(item)

  return (
    <li className="received-secret">
      <div className="received-secret-head">
        <div className="received-secret-meta">
          <span className="secret-name">{item.name}</span>
          {binary && <span className="badge">Binary</span>}
        </div>
        <div className="received-secret-actions">
          <Button className="received-secret-btn" aria-controls={valueId} aria-label={`${shown ? 'Hide' : 'Show'} ${item.name}`} onClick={onToggle}
            data-agent-confirm={shown ? undefined : `Show ${item.name} in plaintext.`}>
            <EyeIcon /><span>{shown ? 'Hide' : 'Show'}</span>
          </Button>
          <Button className="received-secret-btn" aria-label={`Copy ${binary ? 'Base64 of ' : ''}${item.name}`} disabled={!value}
            onClick={() => copyText(value, item.name)} data-agent-confirm={`Copy ${item.name} to the clipboard.`}>
            <CopyIcon /><span>{binary ? 'Copy Base64' : 'Copy'}</span>
          </Button>
          {binary && value && (
            <Button className="received-secret-btn" aria-label={`Download ${item.name} as .bin`} onClick={() => downloadBinary(item)}
              data-agent-confirm={`Download ${item.name} as a file.`}>
              <DownloadIcon /><span>Download .bin</span>
            </Button>
          )}
        </div>
      </div>
      <pre id={valueId} className="reveal-value" tabIndex={shown ? 0 : undefined} data-agent-hidden>
        {shown ? value || '(empty)' : <><span aria-hidden="true">••••••••••••</span><span className="visually-hidden">Value hidden</span></>}
      </pre>
    </li>
  )
}

export function ReceivedBundle({ secrets }: { secrets: ReceiveSecretItem[] }) {
  const [shown, setShown] = useState<ReadonlySet<string>>(new Set())
  const items = secrets.map((item) => ({ name: item.name, value: isBinary(item) ? undefined : item.value ?? '', binary: isBinary(item) }))
  const textCount = items.filter((item) => !item.binary).length
  const exportableCount = items.filter(isExportable).length
  const invalidKeys = items.filter((item) => !item.binary && !isValidEnvKey(item.name)).map((item) => item.name)
  const allShown = secrets.length > 0 && secrets.every((item) => shown.has(item.name))

  function toggleOne(name: string) {
    setShown((prev) => {
      const next = new Set(prev)
      if (next.has(name)) next.delete(name)
      else next.add(name)
      return next
    })
  }

  function toggleAll() {
    setShown(allShown ? new Set() : new Set(secrets.map((item) => item.name)))
  }

  return (
    <>
      <div className="row">
        <Button onClick={toggleAll} data-agent-confirm={allShown ? undefined : 'Show all received secrets in plaintext.'}>
          <EyeIcon /><span>{allShown ? 'Hide all' : 'Reveal all'}</span>
        </Button>
        {exportableCount > 0 && (
          <>
            <Button onClick={() => copyText(formatDotenv(items), 'all values as .env')}
              data-agent-confirm="Copy all received values as .env text to the clipboard.">
              <CopyIcon /><span>Copy all (.env)</span>
            </Button>
            <Button onClick={() => downloadFile('secrets.env', formatDotenv(items), 'text/plain;charset=utf-8', 'The file is plaintext. Delete it when you are done.')}
              data-agent-confirm="Download all received values as a plaintext .env file.">
              <DownloadIcon /><span>Download .env</span>
            </Button>
          </>
        )}
      </div>
      {textCount > 0 && textCount < items.length && (
        <p className="note">Binary secrets are left out of .env. Copy or download them below.</p>
      )}
      {invalidKeys.length > 0 && (
        <p className="note">
          Not valid .env keys, so left out of the .env export: <span className="mono">{invalidKeys.join(', ')}</span>. Show or copy {invalidKeys.length === 1 ? 'it' : 'them'} from the list below.
        </p>
      )}
      <ul className="received-secrets">
        {secrets.map((item) => (
          <BundleRow key={item.name} item={item} shown={shown.has(item.name)} onToggle={() => toggleOne(item.name)} />
        ))}
      </ul>
    </>
  )
}
