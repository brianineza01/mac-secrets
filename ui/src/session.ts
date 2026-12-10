export type Heartbeat = 'alive' | 'ended' | 'gone' | 'unknown'

export const HEARTBEAT_MS = 2000
const CONFIRM_MS = 500
const TIMEOUT_MS = 10_000

type Fetch = (input: string, init?: RequestInit) => Promise<Response>

// A 401 means this tab's session is no longer served; a refused connection means the UI stopped.
export async function checkSession(fetcher: Fetch = fetch, timeoutMs = TIMEOUT_MS): Promise<Heartbeat> {
  try {
    const response = await fetcher('/api/heartbeat', {
      credentials: 'same-origin',
      cache: 'no-store',
      signal: AbortSignal.timeout(timeoutMs),
    })
    if (response.ok) return 'alive'
    return response.status === 401 ? 'ended' : 'unknown'
  } catch (error) {
    // A slow server is not a stopped one; only a failed connection is.
    return error instanceof TypeError ? 'gone' : 'unknown'
  }
}

type WatchOptions = {
  onEnded: () => void
  check?: () => Promise<Heartbeat>
  intervalMs?: number
  confirmMs?: number
}

// Polls until the session ends, then calls onEnded once. A failed connection is confirmed by a second
// failure before it counts, so one dropped request cannot close the tab.
export function watchSession({ onEnded, check = () => checkSession(), intervalMs = HEARTBEAT_MS, confirmMs = CONFIRM_MS }: WatchOptions) {
  let stopped = false
  let running = false
  let failures = 0
  let timer: ReturnType<typeof setTimeout> | undefined

  async function tick() {
    if (stopped || running) return
    clearTimeout(timer)
    running = true
    const result = await check()
    running = false
    if (stopped) return
    failures = result === 'gone' ? failures + 1 : 0
    if (result === 'ended' || failures >= 2) {
      stopped = true
      onEnded()
      return
    }
    timer = setTimeout(tick, failures ? confirmMs : intervalMs)
  }

  void tick()
  return {
    now: () => void tick(),
    stop: () => {
      stopped = true
      clearTimeout(timer)
    },
  }
}
