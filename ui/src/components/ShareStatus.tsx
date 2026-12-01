import { Button } from '@ui-sdk/react/button'
import { toast } from '@ui-sdk/react/toast'
import type { ShareStatus } from '../api'
import { CopyIcon } from '../icons'
import { shareOutcome } from '../shares'
import { errorMessage } from '../vault'

export function ShareChips({ share, canceling = false }: { share: ShareStatus; canceling?: boolean }) {
  const outcome = shareOutcome(share)

  return (
    <div className="share-chips" role="status">
      {share.state === 'closed' ? (
        <span className={`badge ${outcome.tone}`}>{outcome.label}</span>
      ) : canceling ? (
        <span className="badge">Canceling…</span>
      ) : share.state === 'starting' ? (
        <span className="badge accent">Starting</span>
      ) : (
        <>
          <span className={`badge ${share.claimed ? 'ok' : 'accent'}`}>
            {share.claimed ? 'Claimed' : share.visited ? 'Link opened' : 'Waiting'}
          </span>
          {share.wrong_tries > 0 && (
            <span className="badge warn">{share.wrong_tries} wrong {share.wrong_tries === 1 ? 'password' : 'passwords'}</span>
          )}
        </>
      )}
    </div>
  )
}

export function ShareCopy({ value, kind, context, disabled }: {
  value: string
  kind: 'link' | 'password'
  context?: string
  disabled?: boolean
}) {
  async function copy() {
    try {
      if (!navigator.clipboard) throw new Error('The browser clipboard is unavailable.')
      await navigator.clipboard.writeText(value)
      toast.success(kind === 'link' ? 'Share link copied' : 'Share password copied')
    } catch (error) {
      toast.error(errorMessage(error))
    }
  }

  return (
    <Button
      onClick={copy}
      disabled={disabled}
      aria-description={context}
      data-agent-confirm={`Copy the share ${kind} to the clipboard.`}
    >
      <CopyIcon />Copy {kind}
    </Button>
  )
}
