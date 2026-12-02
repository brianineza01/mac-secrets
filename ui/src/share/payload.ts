import type { Payload } from './crypto'

export type Closure = 'pending' | 'closed' | 'unconfirmed'

export const isBundle = (payload: Payload) => payload.secrets.length > 1 || Boolean(payload.title)

export function secretCount(count: number) {
  return `${count} ${count === 1 ? 'secret' : 'secrets'}`
}

export function revealedTitle(payload: Payload) {
  if (!isBundle(payload)) return payload.secrets[0].name
  return payload.title || secretCount(payload.secrets.length)
}
