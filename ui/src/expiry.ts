import { useEffect, useState } from 'react'

export function secondsUntil(timestamp: string, now: number): number {
  return Math.max(0, Math.ceil((Date.parse(timestamp) - now) / 1000))
}

// Re-renders every second so countdowns and "expires in" labels stay live.
export function useNow(): number {
  const [now, setNow] = useState(Date.now)
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 1000)
    return () => clearInterval(timer)
  }, [])
  return now
}
