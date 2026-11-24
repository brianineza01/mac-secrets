import { useEffect, useState } from 'react'

export const CONFIRM_ON_MAC = 'Confirm on your Mac…'
export const CONFIRM_DETAIL = 'Confirm on your Mac (Touch ID or password)'

// A request that resolves at once never showed a sheet, so only a slower one counts as waiting on the Mac.
export function usePrompting(pending: boolean) {
  const [waiting, setWaiting] = useState(false)
  useEffect(() => {
    if (!pending) return
    const timer = setTimeout(() => setWaiting(true), 400)
    return () => {
      clearTimeout(timer)
      setWaiting(false)
    }
  }, [pending])
  return waiting
}
