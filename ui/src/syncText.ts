export type SyncDevice = { id: string; name: string; this: boolean; last_change?: string }

export type SyncConflict = {
  id: number
  project: string
  env: string
  secret: string
  hint: string
  device: string
  device_name: string
  updated_at?: string
  reason: string
  recorded_at: string
  removed: boolean
}

export type SyncStatus = {
  enabled: boolean
  endpoint?: string
  bucket?: string
  devices: SyncDevice[]
  pending: { items: number; events: number; records: number }
  conflicts: number
  last_check?: string
  last_push?: string
  last_error?: string
  has_master_key: boolean
  device_id: string
  device_name?: string
  conflict_list: SyncConflict[]
}

export type SyncResult = { pushed: number; pulled: { records: number; items: number; events: number; conflicts: number } }

export const pendingCount = (s: SyncStatus) => s.pending.items + s.pending.events + s.pending.records

export const deviceLabel = (name: string, id: string) => name || id.slice(0, 4)

const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? '' : 's'}`

export function syncSummary(s: SyncStatus, relative: (at: string) => string): { state: 'ok' | 'warn' | 'error'; text: string } {
  if (s.last_error) return { state: 'error', text: 'Sync failed' }
  if (s.conflicts > 0) return { state: 'warn', text: plural(s.conflicts, 'sync conflict') }
  if (!s.has_master_key) return { state: 'warn', text: 'Master key missing' }
  const waiting = pendingCount(s)
  if (waiting > 0) return { state: 'warn', text: `${waiting} waiting to sync` }
  return { state: 'ok', text: s.last_check ? `Synced ${relative(s.last_check)}` : 'Sync on' }
}
