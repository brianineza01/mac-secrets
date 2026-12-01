import { Button } from '@ui-sdk/react/button'
import { formatDate, relativeTime, type ShareStatus } from '../api'
import { Empty, PageHeader, Panel } from '../components/Page'
import { ShareChips, ShareCopy } from '../components/ShareStatus'
import { LinkIcon } from '../icons'
import { shareOutcome, useCancelShare, useShares } from '../shares'

export function SharesView() {
  const { shares, loading, error, refresh } = useShares()

  return (
    <div className="page">
      <PageHeader title="Shares" description="Live and recent single-use links from this session." />
      <Panel className="table-panel">
        {error && (
          <div className="table-toolbar">
            <p className="form-error" role="alert">{error}</p>
            <Button onClick={refresh}>Retry</Button>
          </div>
        )}
        {shares.length > 0 ? (
          <ul className="shares-list">
            {shares.map((share) => <ShareRow key={share.id} share={share} />)}
          </ul>
        ) : !error && (
          <Empty icon={<LinkIcon />} title={loading ? 'Loading shares…' : 'No shares yet'}>
            {!loading && <p>Share a secret from its row. Each share gets its own link that closes after one use.</p>}
          </Empty>
        )}
      </Panel>
    </div>
  )
}

function ShareRow({ share }: { share: ShareStatus }) {
  const { cancel, canceling } = useCancelShare(share.id)
  const { name, project, env, state, created_at, expires_at, closed_at, url, password } = share
  const context = `${name} in ${project}/${env}`

  return (
    <li className="share-list-row">
      <div className="share-list-detail">
        <h2 className="mono">{name}</h2>
        <p className="muted">{project}/{env}</p>
        <div className="share-times">
          <span>Created <time dateTime={created_at} title={formatDate(created_at)}>{relativeTime(created_at)}</time></span>
          {state === 'live' && expires_at && (
            <span>Expires <time dateTime={expires_at} title={formatDate(expires_at)}>{relativeTime(expires_at, 'soon')}</time></span>
          )}
          {state === 'closed' && closed_at && (
            <span>Closed <time dateTime={closed_at} title={formatDate(closed_at)}>{relativeTime(closed_at)}</time></span>
          )}
        </div>
      </div>
      <div className="share-list-status">
        <ShareChips share={share} canceling={canceling} />
        {state === 'closed' && <p className="muted">{shareOutcome(share).message}</p>}
      </div>
      {state !== 'closed' && (
        <div className="row share-list-actions">
          {state === 'live' && url && <ShareCopy kind="link" value={url} context={context} disabled={canceling} />}
          {state === 'live' && password && <ShareCopy kind="password" value={password} context={context} disabled={canceling} />}
          <Button data-variant="destructive" onClick={cancel} disabled={canceling} aria-description={context}
            data-agent-confirm="Close this share so the recipient can no longer open it.">Cancel share</Button>
        </div>
      )}
    </li>
  )
}
