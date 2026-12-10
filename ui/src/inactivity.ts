export const TAB_TIMEOUT_MS = 2 * 60_000
export const WARNING_MS = 30_000

const ACTIVITY_EVENTS = ['pointermove', 'pointerdown', 'keydown', 'wheel', 'scroll', 'touchstart'] as const

type InactivityOptions = {
  onWarn: (closesAt: number) => void
  onResume: () => void
  onExpire: () => void
  timeoutMs?: number
  warningMs?: number
  // While this returns true (a Touch ID sheet is open, say) the person is busy elsewhere, not away.
  busy?: () => boolean
  target?: EventTarget
  now?: () => number
}

// Warns after timeoutMs without input, then expires warningMs later unless input arrives first. Deadlines are
// timestamps, so a background tab whose timers were throttled still expires on time when they next run.
export function watchInactivity({
  onWarn, onResume, onExpire, timeoutMs = TAB_TIMEOUT_MS, warningMs = WARNING_MS,
  busy = () => false, target = globalThis, now = Date.now,
}: InactivityOptions) {
  let last = now()
  let closesAt = 0
  let stopped = false
  let timer: ReturnType<typeof setTimeout> | undefined
  let pointer = ''

  const schedule = (at: number) => {
    clearTimeout(timer)
    timer = setTimeout(check, Math.max(0, at - now()))
  }

  function check() {
    if (stopped) return
    const at = now()
    if (busy()) {
      last = at
      if (closesAt) {
        closesAt = 0
        onResume()
      }
    }
    if (closesAt) {
      if (at < closesAt) return schedule(closesAt)
      stop()
      onExpire()
      return
    }
    if (at - last < timeoutMs) return schedule(last + timeoutMs)
    closesAt = at + warningMs
    onWarn(closesAt)
    schedule(closesAt)
  }

  function activity(event: Event) {
    if (stopped) return
    // Browsers send a pointermove without motion when content changes under a resting pointer, such as the
    // warning itself appearing, so only a changed position counts.
    if (event.type === 'pointermove' && 'screenX' in event) {
      const { screenX, screenY } = event as PointerEvent
      const position = `${screenX},${screenY}`
      if (position === pointer) return
      pointer = position
    }
    last = now()
    if (closesAt) {
      closesAt = 0
      onResume()
      schedule(last + timeoutMs)
    }
  }

  function stop() {
    stopped = true
    clearTimeout(timer)
    for (const type of ACTIVITY_EVENTS) target.removeEventListener(type, activity, { capture: true })
  }

  for (const type of ACTIVITY_EVENTS) target.addEventListener(type, activity, { capture: true, passive: true })
  schedule(last + timeoutMs)
  return { stop }
}
