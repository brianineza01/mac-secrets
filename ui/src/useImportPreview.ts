import { useEffect, useMemo, useState } from 'react'
import { api, type ImportResult } from './api'
import { errorMessage } from './vault'

type Settled = { key: string; result: ImportResult | null; error: string }

export type ImportPreviewState = {
  result: ImportResult | null
  error: string
  // True while the text or options changed and the dry run for them has not come back yet.
  pending: boolean
}

// Dry-runs the import after a short pause. The body excludes per-key decisions: they don't change the rows.
export function useImportPreview(body: Record<string, unknown>, enabled: boolean, delay = 300): ImportPreviewState {
  const key = useMemo(() => JSON.stringify(body), [body])
  const [settled, setSettled] = useState<Settled | null>(null)

  useEffect(() => {
    if (!enabled) return
    let stale = false
    const timer = setTimeout(async () => {
      let next: Settled
      try {
        next = { key, result: await api<ImportResult>('import', 'POST', { ...JSON.parse(key), dry_run: true }), error: '' }
      } catch (error) {
        next = { key, result: null, error: errorMessage(error) }
      }
      if (!stale) setSettled(next)
    }, delay)
    return () => {
      stale = true
      clearTimeout(timer)
    }
  }, [key, enabled, delay])

  if (!enabled) return { result: null, error: '', pending: false }
  const current = settled?.key === key
  return { result: current ? settled.result : null, error: current ? settled.error : '', pending: !current }
}
