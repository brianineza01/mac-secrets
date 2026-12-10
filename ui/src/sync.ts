import { useEffect, useSyncExternalStore } from 'react'
import { api } from './api'

import type { SyncStatus } from './syncText.ts'

export type { SyncConflict, SyncResult, SyncStatus } from './syncText.ts'
export { deviceLabel, pendingCount, syncSummary } from './syncText.ts'

let current: SyncStatus | null = null
const listeners = new Set<() => void>()
let watching = false

export async function loadSync() {
  try {
    current = await api<SyncStatus>('sync')
  } catch {
    current = null
  }
  listeners.forEach((listener) => listener())
}

function subscribe(listener: () => void) {
  listeners.add(listener)
  return () => {
    listeners.delete(listener)
  }
}

// Sync state changes in the background, so it is reread when the person moves around; the page never polls.
export function useSync() {
  const status = useSyncExternalStore(subscribe, () => current)
  useEffect(() => {
    if (!watching) {
      watching = true
      window.addEventListener('hashchange', () => void loadSync())
    }
    void loadSync()
  }, [])
  return status
}
