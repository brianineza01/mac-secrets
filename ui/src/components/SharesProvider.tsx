import { useCallback, useEffect, useEffectEvent, useRef, useState } from 'react'
import { ApiError, createShare, listShares, revokeShare, type CreateShare, type ShareStatus } from '../api'
import { SharesContext } from '../shares'
import { errorMessage } from '../vault'

const ACTIVE_POLL_MS = 1000
const IDLE_POLL_MS = 10000

export function SharesProvider({ children }: { children: React.ReactNode }) {
  const [shares, setShares] = useState<ShareStatus[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [revision, setRevision] = useState(0)
  const unavailable = useRef(false)
  const hasActiveShares = useEffectEvent(() => shares.some((share) => share.state !== 'closed'))

  // Resolves to whether the next poll should be fast; a rejected request never stops polling except when sharing is off.
  const load = useCallback(async (signal?: AbortSignal) => {
    try {
      const next = await listShares(signal)
      if (signal?.aborted) return false
      setShares(next)
      setError('')
      unavailable.current = false
      return next.some((share) => share.state !== 'closed')
    } catch (error) {
      if (signal?.aborted) return false
      setError(errorMessage(error))
      if (error instanceof ApiError && [401, 403, 501].includes(error.status)) {
        setShares([])
        unavailable.current = true
      }
      return false
    } finally {
      if (!signal?.aborted) setLoading(false)
    }
  }, [])

  useEffect(() => {
    const controller = new AbortController()
    const { signal } = controller
    let timer: ReturnType<typeof setTimeout>
    let active = hasActiveShares()

    async function poll() {
      active = await load(signal)
      if (signal.aborted || unavailable.current || document.hidden) return
      timer = setTimeout(poll, active ? ACTIVE_POLL_MS : IDLE_POLL_MS)
    }

    // Shares created in another tab, or missed during a failed request, appear when the person comes back.
    const wake = () => {
      if (!document.hidden) setRevision((value) => value + 1)
    }
    document.addEventListener('visibilitychange', wake)
    window.addEventListener('focus', wake)

    void poll()
    return () => {
      controller.abort()
      clearTimeout(timer)
      document.removeEventListener('visibilitychange', wake)
      window.removeEventListener('focus', wake)
    }
  }, [revision, load])

  const refresh = useCallback(() => setRevision((value) => value + 1), [])

  async function create(options: CreateShare) {
    const share = await createShare(options)
    setShares((current) => [share, ...current.filter(({ id }) => id !== share.id)])
    refresh()
    return share.id
  }

  async function revoke(id: string) {
    await revokeShare(id)
    await load()
    refresh()
  }

  return (
    <SharesContext.Provider value={{ shares, loading, error, refresh, create, revoke }}>
      {children}
    </SharesContext.Provider>
  )
}
