import { toast } from '@ui-sdk/react/toast'
import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react'
import { api, ApiError, onRead, requestsInFlight, setCsrf, type Env, type Project, type Selection, type SessionInfo, type Status } from './api'
import { ClockContext } from './clock'
import { formatUntil, lockState, pathOf, untilOf, type LockState } from './locks'
import { parseRoute, routeHref, sameRoute, type Route, type View } from './route'
import { TAB_TIMEOUT_MS, WARNING_MS, watchInactivity } from './inactivity'
import { watchSession } from './session'

export type { Route, View }


// Why the page stopped: the UI server is gone, or nobody used the tab for a while.
export type Ended = '' | 'stopped' | 'inactive'

export type Creating = { kind: 'project' } | { kind: 'env'; project: string } | null

export type RevealOptions = {
  copy?: () => Promise<unknown>
  download?: string
}

export type Revealed = RevealOptions & { title: string; text: string; id: number }

type VaultState = {
  ready: boolean
  fatal: string
  ended: Ended
  projects: Project[]
  status: Status | null
  selection: Selection
  view: View
  clearAfter: string
  shareTunnel: string
  revealed: Revealed | null
  setClearAfter: (value: string) => void
  select: (selection: Selection) => void
  setView: (view: View) => void
  hrefFor: (next: Partial<Route>) => string
  creating: Creating
  setCreating: (creating: Creating) => void
  refresh: (prefer?: Selection) => Promise<void>
  syncLocks: (options?: { announce?: boolean }) => Promise<void>
  currentEnv: Env | undefined
  currentProject: Project | undefined
  reveal: (title: string, load: () => Promise<string>, options?: RevealOptions) => Promise<boolean>
  hide: () => void
}

const VaultContext = createContext<VaultState | null>(null)

export function useVault() {
  const value = useContext(VaultContext)
  if (!value) throw new Error('useVault outside VaultProvider')
  return value
}

// Only names that still exist survive; nothing is picked on the person's behalf.
function existing(projects: Project[], wanted: Selection): Selection {
  const project = projects.find((p) => p.name === wanted.project)
  if (!project) return { project: '', env: '' }
  return { project: project.name, env: project.environments.some((e) => e.name === wanted.env) ? wanted.env : '' }
}

export function VaultProvider({ children }: { children: React.ReactNode }) {
  const [ready, setReady] = useState(false)
  const [fatal, setFatal] = useState('')
  const [ended, setEnded] = useState<Ended>('')
  const [tabTimeout, setTabTimeout] = useState(0)
  const [projects, setProjects] = useState<Project[]>([])
  const [status, setStatus] = useState<Status | null>(null)
  const [route, setRoute] = useState<Route>(() => parseRoute(window.location.hash))
  const [creating, setCreating] = useState<Creating>(null)
  const [clearAfter, setClearAfter] = useState('45s')
  const [shareTunnel, setShareTunnel] = useState('cloudflared')
  const [revealed, setRevealed] = useState<Revealed | null>(null)
  const [now, setNow] = useState(() => Date.now())
  const revision = useRef(0)
  const launchApplied = useRef(false)
  const projectsSeq = useRef(0)
  const lockStates = useRef(new Map<string, LockState>())
  const projectsRef = useRef(projects)
  const routeRef = useRef(route)
  useEffect(() => {
    routeRef.current = route
    projectsRef.current = projects
  }, [route, projects])

  const { view } = route
  const selection = useMemo<Selection>(() => ({ project: route.project, env: route.env }), [route.project, route.env])
  const currentProject = useMemo(() => projects.find((p) => p.name === selection.project), [projects, selection])
  const currentEnv = useMemo(() => currentProject?.environments.find((e) => e.name === selection.env), [currentProject, selection])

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

  // Browsers only let a page close a tab whose history holds one entry, so navigation replaces the
  // address instead of adding to it; that way the tab can close itself when the session ends.
  const navigate = useCallback((next: Route) => {
    const current = routeRef.current
    if (!sameRoute(next, current)) hide()
    routeRef.current = next
    setRoute((prev) => (sameRoute(prev, next) ? prev : next))
    const href = routeHref(next)
    if (window.location.hash !== href) window.history.replaceState(null, '', href)
  }, [hide])

  // A launch with -p/-e opens there when the address names no project; the saved CLI context is never used.
  const refresh = useCallback(async (prefer?: Selection) => {
    const [ps, st] = await Promise.all([loadProjects(false), api<Status>('status')])
    setStatus(st)
    const current = routeRef.current
    const wanted = prefer ?? (current.project || launchApplied.current ? current : st.selection)
    launchApplied.current = true
    navigate({ view: current.view, ...existing(ps, wanted) })
  }, [loadProjects, navigate])

  const select = useCallback((next: Selection) => navigate({ ...routeRef.current, ...next }), [navigate])
  const setView = useCallback((next: View) => navigate({ ...routeRef.current, view: next }), [navigate])
  const hrefFor = useCallback((next: Partial<Route>) => routeHref({ ...route, ...next }), [route])

  useEffect(() => {
    const go = (hash: string) => {
      const next = parseRoute(hash)
      navigate({ view: next.view, ...existing(projectsRef.current, next) })
    }
    const onAddress = () => go(window.location.hash)
    // A plain click on an in-app link would add a history entry, so it navigates in place instead.
    const onClick = (event: MouseEvent) => {
      if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return
      const link = event.target instanceof Element ? event.target.closest('a[href^="#"]') : null
      if (!link || link.hasAttribute('target') || link.hasAttribute('download')) return
      event.preventDefault()
      go(link.getAttribute('href') ?? '')
    }
    window.addEventListener('hashchange', onAddress)
    window.addEventListener('popstate', onAddress)
    document.addEventListener('click', onClick)
    return () => {
      window.removeEventListener('hashchange', onAddress)
      window.removeEventListener('popstate', onAddress)
      document.removeEventListener('click', onClick)
    }
  }, [navigate])

  // Drop everything on screen, including the vault's names, before the tab closes. window.close() is refused
  // for a tab with more than one history entry; the ended screen covers that, with the context cleared
  // from the address.
  const end = useCallback((reason: Exclude<Ended, ''>) => {
    hide()
    toast.dismiss()
    setProjects([])
    setStatus(null)
    setEnded((current) => current || reason)
    window.history.replaceState(null, '', '/')
  }, [hide])

  // Closing waits for the cleared screen to render, so nothing from the vault is on the page as it goes.
  useEffect(() => {
    if (ended) window.close()
  }, [ended])

  useEffect(() => {
    if (ended) return
    const watch = watchSession({ onEnded: () => end('stopped') })
    const wake = () => {
      if (!document.hidden) watch.now()
    }
    document.addEventListener('visibilitychange', wake)
    window.addEventListener('focus', wake)
    return () => {
      watch.stop()
      document.removeEventListener('visibilitychange', wake)
      window.removeEventListener('focus', wake)
    }
  }, [ended, end])

  useEffect(() => {
    if (ended || !tabTimeout) return
    const id = 'inactivity'
    const watch = watchInactivity({
      timeoutMs: tabTimeout,
      warningMs: WARNING_MS,
      busy: () => requestsInFlight() > 0,
      onWarn: (closesAt) => {
        const seconds = Math.max(1, Math.round((closesAt - Date.now()) / 1000))
        toast.warning("It looks like you're no longer using this page.", {
          id,
          duration: Infinity,
          priority: 'assertive',
          description: `This page will automatically close in ${seconds} seconds. Move the pointer or press a key to keep it open.`,
        })
      },
      onResume: () => toast.dismiss(id),
      onExpire: () => end('inactive'),
    })
    return () => {
      watch.stop()
      toast.dismiss(id)
    }
  }, [ended, tabTimeout, end])

  useEffect(() => {
    let live = true
    ;(async () => {
      try {
        const session = await api<SessionInfo>('session')
        setCsrf(session.csrf_token)
        setClearAfter(session.clear_after)
        setShareTunnel(session.share_tunnel || 'cloudflared')
        setTabTimeout((session.tab_timeout_seconds ?? TAB_TIMEOUT_MS / 1000) * 1000)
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
    return () => {
      document.removeEventListener('visibilitychange', onHidden)
      window.removeEventListener('pagehide', hide)
    }
  }, [hide])

  // The first read in a timed environment unlocks it, so refresh lock state right after any read.
  useEffect(
    () =>
      onRead((body) => {
        const project = String(body.project ?? '')
        const name = String(body.env ?? '')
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
      ready, fatal, ended, projects, status, selection, view, clearAfter, shareTunnel, revealed, currentEnv, currentProject, creating,
      setClearAfter, select, setView, hrefFor, setCreating, refresh, syncLocks, reveal, hide,
    }),
    [ready, fatal, ended, projects, status, selection, view, clearAfter, shareTunnel, revealed, currentEnv, currentProject, creating, select, setView, hrefFor, refresh, syncLocks, reveal, hide],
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
