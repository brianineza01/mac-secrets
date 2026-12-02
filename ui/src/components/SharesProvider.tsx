import { useCallback, useEffect, useRef, useState } from 'react'
import { ApiError, createShare, listShares, revokeShare, type CreateShare, type ShareStatus } from '../api'
import { SharesContext } from '../shares'
import { errorMessage } from '../vault'

const ACTIVE_POLL_MS = 1000

export function SharesProvider({ children }: { children: React.ReactNode }) {
  const [shares, setShares] = useState<ShareStatus[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [revision, setRevision] = useState(0)
  const unavailable = useRef(false)
  const wasActive = useRef(false)
  // Resolves to whether any share is still active; only then is background polling worthwhile.
  const load = useCallback(async (signal?: AbortSignal, poll = false) => {
    try {
      const next = await listShares(signal, { poll })
      if (signal?.aborted) return false
      setShares(next)
      setError('')
      unavailable.current = false
      wasActive.current = next.some((share) => share.state === 'starting' || share.state === 'live')
      return wasActive.current
    } catch (error) {
      if (signal?.aborted) return false
      setError(errorMessage(error))
      if (error instanceof ApiError && [401, 403, 501].includes(error.status)) {
        setShares([])
        unavailable.current = true
        wasActive.current = false
      }
      // A failed request keeps polling only while a share was last seen active.
      return wasActive.current
    } finally {
      if (!signal?.aborted) setLoading(false)
    }
  }, [])

  useEffect(() => {
    const controller = new AbortController()
    const { signal } = controller
    let timer: ReturnType<typeof setTimeout>

    // Idle tabs make no background requests, so an unattended open tab lets the server shut down on idle.
    async function poll(background: boolean) {
      const active = await load(signal, background)
      if (signal.aborted || unavailable.current || document.hidden || !active) return
      timer = setTimeout(() => void poll(true), ACTIVE_POLL_MS)
    }

    // Shares created in another tab, or missed during a failed request, appear when the person comes back.
    const wake = () => {
      if (!document.hidden) setRevision((value) => value + 1)
    }
    document.addEventListener('visibilitychange', wake)
    window.addEventListener('focus', wake)

    void poll(false)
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
