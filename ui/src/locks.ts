import type { Env } from './api'

export type LockState = 'always' | 'locked' | 'unlocked'

export const DEFAULT_TIMED_SECONDS = 4 * 60 * 60
export const MIN_SECONDS = 60
export const MAX_SECONDS = 24 * 60 * 60

type Locking = Pick<Env, 'unlock_ttl_seconds' | 'unlocked_until'>

export function untilOf(env: Locking) {
  return env.unlocked_until ? Date.parse(env.unlocked_until) : 0
}

export function lockState(env: Locking, now: number): LockState {
  if (env.unlock_ttl_seconds === 0) return 'always'
  return untilOf(env) > now ? 'unlocked' : 'locked'
}

const plural = (count: number, unit: string) => `${count} ${unit}${count === 1 ? '' : 's'}`

export function describeDuration(seconds: number) {
  const hours = Math.floor(seconds / 3600)
  const minutes = Math.floor((seconds % 3600) / 60)
  const rest = seconds % 60
  return [hours && plural(hours, 'hour'), minutes && plural(minutes, 'minute'), rest && plural(rest, 'second')]
    .filter(Boolean)
    .join(' ')
}

export const describePolicy = (ttl: number) => (ttl === 0 ? 'Asks every time' : `Unlocks for ${describeDuration(ttl)}`)

// The compact form the server reads: 5400 -> "1h30m".
export function durationText(seconds: number) {
  const hours = Math.floor(seconds / 3600)
  const minutes = Math.floor((seconds % 3600) / 60)
  const rest = seconds % 60
  return `${hours ? hours + 'h' : ''}${minutes ? minutes + 'm' : ''}${rest ? rest + 's' : ''}` || '0s'
}

const UNIT_SECONDS: Record<string, number> = { h: 3600, m: 60, s: 1 }

// Reads 30m, 1h, 1h30m, 1.5h and 90s. Returns null when the text is not a whole number of seconds.
export function parseDuration(raw: string) {
  const text = raw.trim().toLowerCase().replace(/\s+/g, '')
  if (!/^(\d+(\.\d+)?[hms])+$/.test(text)) return null
  let total = 0
  for (const [, amount, unit] of text.matchAll(/(\d+(?:\.\d+)?)([hms])/g)) total += Number(amount) * UNIT_SECONDS[unit]
  const whole = Math.round(total)
  return Math.abs(total - whole) < 1e-6 ? whole : null
}

export type Length = { seconds: number } | { error: string }

export function readLength(raw: string, max: number, maxWords: string): Length {
  if (!raw.trim()) return { error: 'Enter a length, like 30m, 1h or 1h30m.' }
  const seconds = parseDuration(raw)
  if (seconds === null) return { error: 'Could not read that as a length. Use hours, minutes or seconds, like 30m, 1h or 1h30m.' }
  if (seconds < MIN_SECONDS) return { error: 'The shortest length is 1 minute. Try 1m or longer.' }
  if (seconds > max) return { error: `The longest length here is ${maxWords}. Try ${durationText(max)} or less.` }
  return { seconds }
}

export function formatUntil(untilMs: number, now: number) {
  const date = new Date(untilMs)
  const time = date.toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit' })
  if (date.toDateString() === new Date(now).toDateString()) return time
  return `${date.toLocaleDateString(undefined, { weekday: 'short' })} ${time}`
}

export function formatRemaining(ms: number) {
  const total = Math.max(0, Math.ceil(ms / 1000))
  const hours = Math.floor(total / 3600)
  const minutes = Math.floor((total % 3600) / 60)
  if (hours >= 1) return `${hours}h ${minutes}m`
  return `${minutes}:${String(total % 60).padStart(2, '0')}`
}

export const pathOf = (env: Pick<Env, 'project' | 'name'>) => `${env.project}/${env.name}`
