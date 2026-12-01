import { useEffect, useEffectEvent, useState } from 'react'
import { ApiError, createShare, listShares, revokeShare, type CreateShare, type ShareStatus } from '../api'
import { SharesContext } from '../shares'
import { errorMessage } from '../vault'

export function SharesProvider({ children }: { children: React.ReactNode }) {
  const [shares, setShares] = useState<ShareStatus[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [revision, setRevision] = useState(0)
  const hasActiveShares = useEffectEvent(() => shares.some((share) => share.state !== 'closed'))

  useEffect(() => {
    const controller = new AbortController()
    const { signal } = controller
    let timer: ReturnType<typeof setTimeout>
    let active = hasActiveShares()

    async function poll() {
      try {
        const next = await listShares(signal)
        if (signal.aborted) return
        setShares(next)
        setError('')
        active = next.some((share) => share.state !== 'closed')
      } catch (error) {
        if (signal.aborted) return
        setError(errorMessage(error))
        if (error instanceof ApiError && [401, 403, 501].includes(error.status)) {
          setShares([])
          active = false
        }
      } finally {
        if (!signal.aborted) {
          setLoading(false)
          if (active) timer = setTimeout(poll, 1000)
        }
      }
    }

    void poll()
    return () => {
      controller.abort()
      clearTimeout(timer)
    }
  }, [revision])

  function refresh() {
    setRevision((value) => value + 1)
  }

  async function create(options: CreateShare) {
    const share = await createShare(options)
    setShares((current) => [share, ...current.filter(({ id }) => id !== share.id)])
    refresh()
    return share.id
  }

  async function revoke(id: string) {
    await revokeShare(id)
    refresh()
  }

  return (
    <SharesContext.Provider value={{ shares, loading, error, refresh, create, revoke }}>
      {children}
    </SharesContext.Provider>
  )
}
