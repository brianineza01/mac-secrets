import { toast } from '@ui-sdk/react/toast'
import { createContext, useContext, useState } from 'react'
import type { CreateShare, ShareStatus } from './api'
import { errorMessage } from './vault'

type SharesState = {
  shares: ShareStatus[]
  loading: boolean
  error: string
  refresh: () => void
  create: (options: CreateShare) => Promise<string>
  revoke: (id: string) => Promise<void>
}

export const SharesContext = createContext<SharesState | null>(null)

export function useShares() {
  const state = useContext(SharesContext)
  if (!state) throw new Error('useShares outside SharesProvider')
  return state
}

const PREVIEW_NAMES = 5

export function previewNames(names: string[]) {
  const shown = names.slice(0, PREVIEW_NAMES).join(', ')
  return names.length > PREVIEW_NAMES ? `${shown} +${names.length - PREVIEW_NAMES} more` : shown
}

const outcomes = {
  delivered: { label: 'Sent', tone: 'ok', message: 'Sent. The link is closed.' },
  claimed: { label: 'Sent', tone: 'ok', message: 'Sent. The link is closed.' },
  expired: { label: 'Expired', tone: '', message: 'The link expired.' },
  burned: { label: 'Destroyed', tone: 'danger', message: 'The share was destroyed after too many wrong passwords.' },
  revoked: { label: 'Canceled', tone: '', message: 'You canceled the share.' },
  failed: { label: 'Failed', tone: 'danger', message: 'The share failed.' },
}

export function shareOutcome(share: ShareStatus) {
  const outcome = share.reason ? outcomes[share.reason] : undefined
  return {
    label: outcome?.label ?? 'Closed',
    tone: outcome?.tone ?? '',
    message: share.error || outcome?.message || 'The link is closed.',
  }
}

export function useCancelShare(id: string | undefined) {
  const { revoke } = useShares()
  const [canceling, setCanceling] = useState(false)

  async function cancel() {
    if (!id || canceling) return
    setCanceling(true)
    try {
      await revoke(id)
    } catch (error) {
      toast.error(errorMessage(error))
    } finally {
      setCanceling(false)
    }
  }

  return { cancel, canceling }
}
