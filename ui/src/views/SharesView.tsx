import { confirm } from '@ui-sdk/react/alert-dialog'
import { Button } from '@ui-sdk/react/button'
import { Switch, SwitchThumb } from '@ui-sdk/react/switch'
import { toast } from '@ui-sdk/react/toast'
import { useCallback, useEffect, useRef, useState } from 'react'
import {
  approveShareRequest, denyShareRequest, formatDate, listShares, relativeTime, revokeShare, shareTarget,
  type ShareList, type ShareRequest,
} from '../api'
import { Empty, PageHeader, Panel } from '../components/Page'
import { PromptStatus } from '../components/Prompt'
import { CheckIcon, FingerprintIcon, LinkIcon, RefreshIcon, SpinnerIcon } from '../icons'
import { CONFIRM_ON_MAC, usePrompting } from '../prompt'
import { errorMessage, useVault } from '../vault'

const POLL_MS = 3000
// Polling counts as activity for the UI's idle shutdown, so it stops when nobody is using the page.
const POLL_IDLE_MS = 10 * 60 * 1000

const STATE_TONE: Record<string, string> = { active: 'accent', used: '', expired: '', revoked: 'danger' }
const STATUS_TONE: Record<string, string> = { pending: 'accent', approved: 'ok', delivered: 'ok', denied: 'danger', expired: '', canceled: '' }

function useShares() {
  const { setPendingShares } = useVault()
  const [all, setAll] = useState(false)
  const [data, setData] = useState<ShareList | null>(null)
  const seq = useRef(0)
  const load = useCallback(async () => {
    const mine = ++seq.current
    const next = await listShares(all)
    if (mine !== seq.current) return
    setData(next)
    setPendingShares(next.pending.length)
  }, [all, setPendingShares])

  useEffect(() => {
    load().catch((error) => toast.error(errorMessage(error)))
    let last = Date.now()
    const touch = () => { last = Date.now() }
    const events = ['pointerdown', 'keydown', 'focus'] as const
    for (const e of events) window.addEventListener(e, touch)
    const timer = setInterval(() => {
      if (!document.hidden && Date.now() - last < POLL_IDLE_MS) load().catch(() => {})
    }, POLL_MS)
    return () => {
      clearInterval(timer)
      for (const e of events) window.removeEventListener(e, touch)
    }
  }, [load])
  return { data, all, setAll, load }
}

function PendingRequest({ request, onDone }: { request: ShareRequest; onDone: () => Promise<void> }) {
  const [busy, setBusy] = useState<'' | 'approve' | 'deny'>('')
  const waiting = usePrompting(busy === 'approve')
  const share = request.share

  async function approve() {
    setBusy('approve')
    try {
      await approveShareRequest(request.id)
      toast.success(`Sent to ${request.requester}`, { description: 'Their page decrypts it within seconds. The encrypted copy is deleted once collected.' })
      await onDone()
    } catch (error) {
      toast.error(errorMessage(error))
    } finally {
      setBusy('')
    }
  }

  async function deny() {
    setBusy('deny')
    try {
      await denyShareRequest(request.id)
      toast.info(`Denied ${request.requester}`)
      await onDone()
    } catch (error) {
      toast.error(errorMessage(error))
    } finally {
      setBusy('')
    }
  }

  return (
    <article className="share-request" aria-label={`Request from ${request.requester}`}>
      <div className="share-request-who">
        <strong>{request.requester}</strong>
        <span className="muted">
          asked {relativeTime(request.created_at)}
          {request.client_ip && <> · {request.client_ip}</>}
          {share?.label && <> · link for {share.label}</>}
        </span>
      </div>
      <div className="share-code" aria-label={`Code ${request.code}`}>
        <span className="share-code-label">Code</span>
        <span className="mono">{request.code}</span>
      </div>
      <div className="share-request-what">
        <span className="muted">{share ? `${share.project}/${share.env}` : ''}</span>
        <span className="mono">{request.names.length ? request.names.join(', ') : 'No secrets to share'}</span>
      </div>
      <div className="share-request-actions">
        <PromptStatus waiting={waiting} />
        <Button onClick={deny} disabled={busy !== ''}>Deny</Button>
        <Button data-variant="solid" onClick={approve} disabled={busy !== '' || request.names.length === 0}>
          {waiting ? <><SpinnerIcon className="spin" />{CONFIRM_ON_MAC}</> : <><FingerprintIcon />Approve</>}
        </Button>
      </div>
    </article>
  )
}

export function SharesView() {
  const { setView } = useVault()
  const { data, all, setAll, load } = useShares()
  const refresh = useCallback(() => load().catch((error) => toast.error(errorMessage(error))), [load])

  async function revoke(id: string, label: string) {
    const yes = await confirm({
      title: `Stop sharing${label ? ` with ${label}` : ''}?`,
      description: 'The link stops working now. Waiting requests are canceled. Values already delivered stay with the recipient; rotate them if that matters.',
      confirmLabel: 'Revoke link',
      cancelLabel: 'Keep',
    })
    if (!yes) return
    try {
      await revokeShare(id)
      toast.success('Link revoked')
      await load()
    } catch (error) {
      toast.error(errorMessage(error))
    }
  }

  const pending = data?.pending ?? []
  return (
    <div className="page">
      <PageHeader
        title="Shares"
        description="Links you sent. Every request waits here until you approve it with Touch ID, then the values are encrypted to the recipient's browser and delivered once."
        actions={<Button onClick={refresh}><RefreshIcon />Refresh</Button>}
      />

      {data && !data.origin && (
        <div className="callout" role="note">
          <strong><LinkIcon />Links need a public address</strong>
          <p>Run <code>mac-secrets serve --public-url https://secrets.example.com</code> behind Cloudflare Tunnel or Tailscale Funnel. New links use that address.</p>
        </div>
      )}

      <Panel title="Waiting for approval" description="Compare the code with the one the recipient sees before you approve.">
        {pending.length === 0 ? (
          <Empty icon={<CheckIcon />} title={data ? 'No requests waiting' : 'Loading…'}>
            {data && <p>Create a link from a secret's menu on the <button type="button" className="link" onClick={() => setView('secrets')}>Secrets</button> page.</p>}
          </Empty>
        ) : (
          <div className="share-requests">
            {pending.map((r) => <PendingRequest key={r.id} request={r} onDone={load} />)}
          </div>
        )}
      </Panel>

      <Panel
        className="table-panel"
        title="Links"
        actions={
          <label className="inline-switch">
            <Switch checked={all} onCheckedChange={setAll}><SwitchThumb /></Switch>
            Show ended
          </label>
        }
      >
        {!data || data.shares.length === 0 ? (
          <Empty icon={<LinkIcon />} title={data ? (all ? 'No links yet' : 'No active links') : 'Loading…'} />
        ) : (
          <div className="table-scroll">
            <table className="table">
              <thead>
                <tr><th>Shares</th><th>For</th><th>State</th><th>Uses</th><th>Expires</th><th className="col-actions"><span className="visually-hidden">Actions</span></th></tr>
              </thead>
              <tbody>
                {data.shares.map((s) => (
                  <tr key={s.id}>
                    <td>
                      <span className="muted">{s.project}/{s.env}</span>{' '}
                      <span className="mono">{s.whole_env ? 'all secrets' : s.names.join(', ')}</span>
                    </td>
                    <td>{s.label || <span className="muted">—</span>}</td>
                    <td>
                      <span className={`badge ${STATE_TONE[s.state]}`}>{s.state}</span>
                      {s.state === 'revoked' && s.revoke_reason && <span className="muted"> {s.revoke_reason}</span>}
                      {s.failed_attempts > 0 && s.state === 'active' && <span className="muted"> {s.failed_attempts} wrong password{s.failed_attempts === 1 ? '' : 's'}</span>}
                    </td>
                    <td>{s.uses}/{s.max_uses}</td>
                    <td title={formatDate(s.expires_at)} className="nowrap">{formatDate(s.expires_at)}</td>
                    <td className="col-actions">
                      {s.state === 'active' && <Button onClick={() => revoke(s.id, s.label)}>Revoke</Button>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      {data && data.recent.length > 0 && (
        <Panel className="table-panel" title="Recent requests">
          <div className="table-scroll">
            <table className="table">
              <thead><tr><th>From</th><th>Code</th><th>Shares</th><th>Status</th><th>When</th><th>IP</th></tr></thead>
              <tbody>
                {data.recent.map((r) => (
                  <tr key={r.id}>
                    <td>{r.requester}</td>
                    <td className="mono nowrap">{r.code}</td>
                    <td className="mono">{r.names.length ? r.names.join(', ') : r.share ? shareTarget(r.share) : '—'}</td>
                    <td><span className={`badge ${STATUS_TONE[r.status]}`}>{r.status}</span></td>
                    <td className="nowrap" title={formatDate(r.decided_at ?? r.created_at)}>{relativeTime(r.decided_at ?? r.created_at)}</td>
                    <td className="muted">{r.client_ip || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}
    </div>
  )
}
