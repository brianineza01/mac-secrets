import { toast } from '@ui-sdk/react/toast'
import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react'
import { api, ApiError, onRead, setCsrf, type Env, type Project, type Selection, type Status } from './api'
import { ClockContext } from './clock'
import { formatUntil, lockState, pathOf, untilOf, type LockState } from './locks'

export type View = 'secrets' | 'shares' | 'transfer' | 'activity' | 'generate' | 'vault'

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
  syncLocks: (options?: { announce?: boolean }) => Promise<void>
  currentEnv: Env | undefined
  reveal: (title: string, load: () => Promise<string>, options?: RevealOptions) => Promise<boolean>
  hide: () => void
  pendingShares: number
  setPendingShares: (count: number) => void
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
  const [pendingShares, setPendingShares] = useState(0)
  const [now, setNow] = useState(() => Date.now())
  const revision = useRef(0)
  const projectsSeq = useRef(0)
  const lockStates = useRef(new Map<string, LockState>())
  const projectsRef = useRef(projects)
  const selectionRef = useRef(selection)
  useEffect(() => {
    selectionRef.current = selection
    projectsRef.current = projects
  }, [selection, projects])

  const currentEnv = useMemo(
    () => projects.find((p) => p.name === selection.project)?.environments.find((e) => e.name === selection.env),
    [projects, selection],
  )

  const anyUnlocked = useMemo(
    () => projects.some((p) => p.environments.some((e) => lockState(e, now) === 'unlocked')),
    [projects, now],
  )
  useEffect(() => {
    if (!anyUnlocked) return
    const timer = setInterval(() => setNow(Date.now()), 1000)
    return () => clearInterval(timer)
  }, [anyUnlocked])

  // Lock changes the person did not just make (expiry, a first read, the CLI) are announced once, as a toast.
  const applyProjects = useCallback((ps: Project[], announce: boolean) => {
    const at = Date.now()
    const next = new Map<string, LockState>()
    const changes: { env: Env; state: LockState }[] = []
    for (const p of ps) {
      for (const e of p.environments) {
        const key = pathOf(e)
        const state = lockState(e, at)
        next.set(key, state)
        const before = lockStates.current.get(key)
        if (announce && before && state !== 'always' && before !== 'always' && before !== state) changes.push({ env: e, state })
      }
    }
    lockStates.current = next
    setProjects(ps)
    setNow(at)
    for (const { env, state } of changes) {
      if (state === 'unlocked') {
        toast.info(`${pathOf(env)} is unlocked until ${formatUntil(untilOf(env), at)}`, {
          description: 'Reads are silent until then. Lock it again any time from its header.',
        })
      } else {
        toast.info(`${pathOf(env)} is locked`, { description: 'The next reveal, copy or export asks for Touch ID.' })
      }
    }
  }, [])

  const loadProjects = useCallback(async (announce: boolean) => {
    const seq = ++projectsSeq.current
    const ps = await api<Project[]>('projects')
    if (seq === projectsSeq.current) applyProjects(ps, announce)
    return ps
  }, [applyProjects])

  const syncLocks = useCallback(async ({ announce = false } = {}) => {
    await loadProjects(announce)
  }, [loadProjects])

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
    const [ps, st] = await Promise.all([loadProjects(false), api<Status>('status')])
    setStatus(st)
    const current = selectionRef.current
    const wanted = { project: prefer.project ?? current.project, env: prefer.env ?? (prefer.project ? undefined : current.env) }
    const next = resolve(ps, wanted.project ? wanted : st.selection, st.selection)
    setSelection((prev) => (prev.project === next.project && prev.env === next.env ? prev : next))
  }, [loadProjects])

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

  // The first read in a timed environment unlocks it, so refresh lock state right after any read.
  useEffect(
    () =>
      onRead((body) => {
        const project = String(body.project ?? selectionRef.current.project)
        const name = String(body.env ?? selectionRef.current.env)
        const env = projectsRef.current.find((p) => p.name === project)?.environments.find((e) => e.name === name)
        if (env && env.unlock_ttl_seconds > 0) syncLocks({ announce: true }).catch(() => {})
      }),
    [syncLocks],
  )

  // Re-check once when an unlock runs out, and when the tab returns after timers were paused.
  const nextExpiry = useMemo(() => {
    const times = projects.flatMap((p) => p.environments.map(untilOf)).filter((t) => t > 0)
    return times.length ? Math.min(...times) : 0
  }, [projects])
  useEffect(() => {
    if (!nextExpiry) return
    const timer = setTimeout(() => syncLocks({ announce: true }).catch(() => {}), Math.max(0, nextExpiry - Date.now()) + 400)
    return () => clearTimeout(timer)
  }, [nextExpiry, syncLocks])

  useEffect(() => {
    const onVisible = () => {
      if (!document.hidden && projectsRef.current.some((p) => p.environments.some((e) => e.unlock_ttl_seconds > 0))) {
        syncLocks({ announce: true }).catch(() => {})
      }
    }
    document.addEventListener('visibilitychange', onVisible)
    return () => document.removeEventListener('visibilitychange', onVisible)
  }, [syncLocks])

  const value = useMemo(
    () => ({
      ready, fatal, projects, status, selection, view, clearAfter, revealed, currentEnv,
      setClearAfter, select, setView, refresh, syncLocks, reveal, hide, pendingShares, setPendingShares,
    }),
    [ready, fatal, projects, status, selection, view, clearAfter, revealed, currentEnv, select, setView, refresh, syncLocks, reveal, hide, pendingShares],
  )
  return (
    <VaultContext value={value}>
      <ClockContext value={now}>{children}</ClockContext>
    </VaultContext>
  )
}

export function errorMessage(error: unknown) {
  if (error instanceof ApiError && error.status === 403 && /cancel/i.test(error.message)) {
    return 'Touch ID was canceled. Nothing changed.'
  }
  return error instanceof Error ? error.message : String(error)
}
