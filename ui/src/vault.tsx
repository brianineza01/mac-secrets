import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react'
import { api, setCsrf, type Project, type Selection, type Status } from './api'

export type View = 'secrets' | 'transfer' | 'activity' | 'generate' | 'vault'

export type RevealOptions = {
  copy?: () => Promise<unknown>
  download?: string
}

export type Revealed = RevealOptions & { title: string; text: string; id: number }

type VaultState = {
  ready: boolean
  fatal: string
  projects: Project[]
  status: Status | null
  selection: Selection
  view: View
  clearAfter: string
  revealed: Revealed | null
  setClearAfter: (value: string) => void
  select: (selection: Selection) => void
  setView: (view: View) => void
  refresh: (prefer?: Partial<Selection>) => Promise<void>
  reveal: (title: string, load: () => Promise<string>, options?: RevealOptions) => Promise<boolean>
  hide: () => void
}

const VaultContext = createContext<VaultState | null>(null)

export function useVault() {
  const value = useContext(VaultContext)
  if (!value) throw new Error('useVault outside VaultProvider')
  return value
}

function resolve(projects: Project[], wanted: Partial<Selection>, fallback: Selection): Selection {
  const project =
    projects.find((p) => p.name === wanted.project) ??
    projects.find((p) => p.name === fallback.project) ??
    projects[0]
  if (!project) return { project: '', env: '' }
  const env =
    project.environments.find((e) => e.name === wanted.env) ??
    project.environments.find((e) => e.name === fallback.env) ??
    project.environments[0]
  return { project: project.name, env: env?.name ?? '' }
}

export function VaultProvider({ children }: { children: React.ReactNode }) {
  const [ready, setReady] = useState(false)
  const [fatal, setFatal] = useState('')
  const [projects, setProjects] = useState<Project[]>([])
  const [status, setStatus] = useState<Status | null>(null)
  const [selection, setSelection] = useState<Selection>({ project: '', env: '' })
  const [view, setViewState] = useState<View>('secrets')
  const [clearAfter, setClearAfter] = useState('45s')
  const [revealed, setRevealed] = useState<Revealed | null>(null)
  const revision = useRef(0)
  const selectionRef = useRef(selection)
  useEffect(() => {
    selectionRef.current = selection
  }, [selection])

  const hide = useCallback(() => {
    revision.current++
    setRevealed(null)
  }, [])

  const reveal = useCallback(async (title: string, load: () => Promise<string>, options: RevealOptions = {}) => {
    revision.current++
    setRevealed(null)
    const stamp = revision.current
    const text = await load()
    // Navigating or hiding while Touch ID was pending must not show the value afterwards.
    if (stamp !== revision.current) return false
    setRevealed({ ...options, title, text, id: stamp })
    return true
  }, [])

  const refresh = useCallback(async (prefer: Partial<Selection> = {}) => {
    const [ps, st] = await Promise.all([api<Project[]>('projects'), api<Status>('status')])
    setProjects(ps)
    setStatus(st)
    const current = selectionRef.current
    const wanted = { project: prefer.project ?? current.project, env: prefer.env ?? (prefer.project ? undefined : current.env) }
    const next = resolve(ps, wanted.project ? wanted : st.selection, st.selection)
    setSelection((prev) => (prev.project === next.project && prev.env === next.env ? prev : next))
  }, [])

  const select = useCallback((next: Selection) => {
    hide()
    setSelection(next)
  }, [hide])

  const setView = useCallback((next: View) => {
    hide()
    setViewState(next)
  }, [hide])

  useEffect(() => {
    let live = true
    ;(async () => {
      try {
        const session = await api<{ csrf_token: string; clear_after: string }>('session')
        setCsrf(session.csrf_token)
        setClearAfter(session.clear_after)
        await refresh()
      } catch (error) {
        if (live) setFatal(error instanceof Error ? error.message : String(error))
      } finally {
        if (live) setReady(true)
      }
    })()
    return () => {
      live = false
    }
  }, [refresh])

  useEffect(() => {
    const onHidden = () => {
      if (document.hidden) hide()
    }
    document.addEventListener('visibilitychange', onHidden)
    window.addEventListener('pagehide', hide)
    window.addEventListener('popstate', hide)
    return () => {
      document.removeEventListener('visibilitychange', onHidden)
      window.removeEventListener('pagehide', hide)
      window.removeEventListener('popstate', hide)
    }
  }, [hide])

  const value = useMemo(
    () => ({ ready, fatal, projects, status, selection, view, clearAfter, revealed, setClearAfter, select, setView, refresh, reveal, hide }),
    [ready, fatal, projects, status, selection, view, clearAfter, revealed, select, setView, refresh, reveal, hide],
  )
  return <VaultContext value={value}>{children}</VaultContext>
}

export function errorMessage(error: unknown) {
  return error instanceof Error ? error.message : String(error)
}
