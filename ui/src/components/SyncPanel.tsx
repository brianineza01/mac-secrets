import { confirm } from '@ui-sdk/react/alert-dialog'
import { Button } from '@ui-sdk/react/button'
import { toast } from '@ui-sdk/react/toast'
import { useState } from 'react'
import { api, formatDate, relativeTime } from '../api'
import { CloudIcon, KeyIcon, RefreshIcon, SpinnerIcon, TerminalIcon } from '../icons'
import { deviceLabel, loadSync, pendingCount, syncSummary, useSync, type SyncConflict, type SyncResult } from '../sync'
import { errorMessage, useVault } from '../vault'
import { Panel } from './Page'

const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? '' : 's'}`

const hostOf = (endpoint = '') => {
  try {
    return new URL(endpoint).host
  } catch {
    return endpoint
  }
}

export function SyncPanel() {
  const sync = useSync()
  const { refresh } = useVault()
  const [busy, setBusy] = useState(false)

  if (!sync) return null

  if (!sync.enabled) {
    return (
      <Panel title="Sync" description="Keep this vault in step with your other Macs through a Cloudflare R2 bucket.">
        <div className="callout">
          <strong><TerminalIcon />Set it up in your terminal</strong>
          <p>
            Run <code>mac-secrets sync setup</code> on the first Mac and <code>mac-secrets sync join</code> on the
            others. The connection code and the master key are only ever shown in your terminal, never in this page.
          </p>
        </div>
      </Panel>
    )
  }

  async function syncNow() {
    setBusy(true)
    try {
      const result = await api<SyncResult>('sync/now', 'POST', {})
      await Promise.all([loadSync(), refresh()])
      const changes = result.pushed + result.pulled.items
      if (result.pulled.conflicts > 0) toast.warning(`${plural(result.pulled.conflicts, 'new conflict')} to review below`)
      else toast.success(changes ? `Uploaded ${plural(result.pushed, 'record')}, applied ${plural(result.pulled.items, 'change')}` : 'Already up to date')
    } catch (error) {
      await loadSync()
      toast.error(errorMessage(error))
    } finally {
      setBusy(false)
    }
  }

  const waiting = pendingCount(sync)

  return (
    <>
      <Panel
        title="Sync"
        description="Changes upload as you make them, and a background agent on each Mac checks for the others' changes every minute."
        actions={<Button onClick={syncNow} disabled={busy}>{busy ? <SpinnerIcon className="spin" /> : <RefreshIcon />}Sync now</Button>}
      >
        <div className="split sync-split">
          <dl className="facts">
            <dt>Storage</dt>
            <dd><span className="mono">{sync.bucket}</span> <span className="muted">· {hostOf(sync.endpoint)}</span></dd>
            <dt>Last check</dt>
            <dd>
              {sync.last_check ? relativeTime(sync.last_check) : 'Not yet'}
              {sync.last_error ? <span className="badge danger">Failed</span> : sync.last_check && <span className="badge ok">Up to date</span>}
            </dd>
            <dt>Waiting</dt>
            <dd>{waiting ? `${plural(waiting, 'change')} to upload` : 'Nothing to upload'}</dd>
          </dl>
          <ul className="device-list" aria-label="Macs in this vault">
            {sync.devices.map((d) => (
              <li key={d.id}>
                <CloudIcon />
                <strong>{deviceLabel(d.name, d.id)}</strong>
                {d.this ? <span className="badge accent">This Mac</span> : <span className="muted">Last change {relativeTime(d.last_change)}</span>}
              </li>
            ))}
          </ul>
        </div>
        {sync.last_error && (
          <div className="callout danger" role="alert">
            <strong>Sync stopped</strong>
            <p className="break">{sync.last_error}</p>
          </div>
        )}
        {!sync.has_master_key && (
          <div className="callout warn">
            <strong><KeyIcon />The master key isn't on this Mac yet</strong>
            <p>Names and history sync, but values can't be read here. Run <code>mac-secrets key export</code> on the other Mac, then <code>mac-secrets key import</code> here.</p>
          </div>
        )}
      </Panel>
      {sync.conflict_list.length > 0 && <ConflictsPanel conflicts={sync.conflict_list} />}
    </>
  )
}

function ConflictsPanel({ conflicts }: { conflicts: SyncConflict[] }) {
  const { refresh } = useVault()

  async function restore(c: SyncConflict) {
    try {
      await api('sync/resolve', 'POST', { id: c.id, keep: 'other' })
      await Promise.all([loadSync(), refresh()])
      toast.success(`Restored ${c.secret} in ${c.project}/${c.env}`)
    } catch (error) {
      toast.error(errorMessage(error))
    }
  }

  async function dismiss(c: SyncConflict) {
    const ok = await confirm({
      title: `Dismiss the kept value of ${c.secret}?`,
      description: `The value from ${deviceLabel(c.device_name, c.device)} is deleted. The current value of ${c.project}/${c.env}/${c.secret} stays as it is.`,
      confirmLabel: 'Dismiss',
      cancelLabel: 'Keep it',
    })
    if (!ok) return
    try {
      await api('sync/resolve', 'POST', { id: c.id, keep: 'current' })
      await loadSync()
      toast.success('Dismissed')
    } catch (error) {
      toast.error(errorMessage(error))
    }
  }

  return (
    <Panel
      title={<>Conflicts <span className="badge warn">{conflicts.length}</span></>}
      description="Both Macs changed these before syncing. The later change is current on both; the other value is kept here, still encrypted, for 30 days."
    >
      <div className="table-scroll">
        <table className="table">
          <thead>
            <tr><th>Secret</th><th>Kept value</th><th>From</th><th className="col-created">Changed</th><th>Why</th><th className="col-actions"><span className="visually-hidden">Actions</span></th></tr>
          </thead>
          <tbody>
            {conflicts.map((c) => (
              <tr key={c.id}>
                <td><strong className="mono">{c.secret}</strong><div className="muted">{c.project}/{c.env}</div></td>
                <td className="mono">{c.removed ? <span className="muted">Removed</span> : c.hint ? `${c.hint}…` : <span className="muted">No hint</span>}</td>
                <td>{deviceLabel(c.device_name, c.device)}</td>
                <td className="muted col-created">{formatDate(c.updated_at)}</td>
                <td className="muted">{c.reason}</td>
                <td className="col-actions">
                  <div className="row-actions">
                    {!c.removed && <Button className="ghost" onClick={() => restore(c)}>Restore</Button>}
                    <Button className="ghost danger-text" onClick={() => dismiss(c)}>Dismiss</Button>
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Panel>
  )
}

export function SyncChip() {
  const sync = useSync()
  if (!sync?.enabled) return null
  const { state, text } = syncSummary(sync, relativeTime)
  return (
    <a className="sync-chip" href="#/vault" data-state={state}>
      <span className="sync-dot" aria-hidden="true" />
      {text}
      <span className="visually-hidden">, open sync settings</span>
    </a>
  )
}
