import './remote.css'
import { Button } from '@ui-sdk/react/button'
import { Dialog, DialogBackdrop, DialogClose, DialogContent, DialogDescription, DialogTitle } from '@ui-sdk/react/dialog'
import { Listbox, ListboxItem } from '@ui-sdk/react/listbox'
import { OverlayHost } from '@ui-sdk/react/overlays'
import { Progress, ProgressIndicator, ProgressTrack } from '@ui-sdk/react/progress'
import { toast } from '@ui-sdk/react/toast'
import { useCallback, useEffect, useMemo, useState } from 'react'
import { CopyIcon, EyeIcon, FingerprintIcon, KeyIcon, LockIcon, RefreshIcon, ShieldIcon, UnlockIcon, XIcon } from '../../icons'
import {
  enrollPasskey,
  getSession,
  listEnvs,
  listSecrets,
  lock,
  reveal,
  signIn,
  signOut,
  unlock,
  type RemoteEnv,
  type RemoteSecret,
  type Session,
} from './api'
import { passkeysSupported, wasCanceled } from './webauthn'

const VISIBLE_SECONDS = 30

function message(error: unknown): string {
  if (wasCanceled(error)) return 'The passkey request was canceled.'
  return error instanceof Error ? error.message : String(error)
}

function policyLabel(seconds: number): string {
  if (seconds === 0) return 'Passkey on every read'
  if (seconds % 3600 === 0) return `Unlocks for ${seconds / 3600}h`
  return `Unlocks for ${Math.round(seconds / 60)}m`
}

function useNow(ms = 1000) {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), ms)
    return () => clearInterval(t)
  }, [ms])
  return now
}

function left(until: string | null, now: number): string | null {
  if (!until) return null
  const s = Math.max(0, Math.round((Date.parse(until) - now) / 1000))
  if (s <= 0) return null
  const h = Math.floor(s / 3600)
  const m = Math.floor((s % 3600) / 60)
  return h > 0 ? `${h}h ${m}m left` : m > 0 ? `${m}m ${s % 60}s left` : `${s}s left`
}

function Gate({ title, children, action, error }: { title: string; children: React.ReactNode; action: React.ReactNode; error?: string }) {
  return (
    <main className="public-shell">
      <section className="gate" aria-labelledby="gate-title">
        <span className="brand-mark large"><LockIcon /></span>
        <h1 id="gate-title">{title}</h1>
        <div className="gate-body">{children}</div>
        {error && <p className="form-error" role="alert">{error}</p>}
        <div className="gate-action">{action}</div>
      </section>
    </main>
  )
}

function SignInGate({ onSession, enrollToken }: { onSession: (s: Session) => void; enrollToken: string }) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const supported = passkeysSupported()

  async function go() {
    setBusy(true)
    setError('')
    try {
      onSession(enrollToken ? await enrollPasskey(enrollToken) : await signIn())
    } catch (e) {
      setError(message(e))
    } finally {
      setBusy(false)
    }
  }

  if (!supported) {
    return (
      <Gate title="Passkeys are unavailable" action={null}>
        <p>This browser cannot use passkeys. Open this page in a current Safari, Chrome, Edge or Firefox.</p>
      </Gate>
    )
  }
  if (enrollToken) {
    return (
      <Gate
        title="Add a passkey"
        error={error}
        action={<Button data-variant="solid" onClick={go} disabled={busy}><FingerprintIcon />{busy ? 'Waiting for passkey…' : 'Create passkey'}</Button>}
      >
        <p>This one-time link from your Mac adds a passkey for remote access to mac-secrets. Your device will ask for Face ID, Touch ID or its PIN.</p>
        <p className="muted">The link stops working once used or after 10 minutes.</p>
      </Gate>
    )
  }
  return (
    <Gate
      title="mac-secrets remote"
      error={error}
      action={<Button data-variant="solid" onClick={go} disabled={busy}><KeyIcon />{busy ? 'Waiting for passkey…' : 'Sign in with a passkey'}</Button>}
    >
      <p>Read the environments you allowed for remote access on your Mac.</p>
      <p className="muted">No passkey yet? On the Mac, run <code>mac-secrets passkey add</code>.</p>
    </Gate>
  )
}

type Shown = { title: string; text: string }

function RevealSheet({ shown, onHide }: { shown: Shown | null; onHide: () => void }) {
  const [remaining, setRemaining] = useState(VISIBLE_SECONDS)

  useEffect(() => {
    if (!shown) return
    const started = Date.now()
    setRemaining(VISIBLE_SECONDS)
    const timer = setInterval(() => {
      const l = VISIBLE_SECONDS - (Date.now() - started) / 1000
      if (l <= 0) onHide()
      else setRemaining(l)
    }, 200)
    const hidden = () => { if (document.hidden) onHide() }
    document.addEventListener('visibilitychange', hidden)
    return () => {
      clearInterval(timer)
      document.removeEventListener('visibilitychange', hidden)
    }
  }, [shown, onHide])

  async function copy() {
    if (!shown) return
    try {
      if (!navigator.clipboard) throw new Error('This browser has no clipboard access.')
      await navigator.clipboard.writeText(shown.text)
      toast.warning('Copied', { description: 'This device’s clipboard is not cleared automatically.' })
    } catch (e) {
      toast.error(message(e))
    }
  }

  return (
    <Dialog open={shown !== null} onOpenChange={(open) => { if (!open) onHide() }}>
      <DialogBackdrop />
      <DialogContent className="reveal-dialog" initialFocus=".reveal-value">
        <header className="dialog-head">
          <span className="dialog-icon"><EyeIcon /></span>
          <div>
            <DialogTitle className="mono">{shown?.title}</DialogTitle>
            <DialogDescription>Visible for {Math.ceil(remaining)}s, then hidden.</DialogDescription>
          </div>
        </header>
        <Progress className="reveal-timer" value={remaining} max={VISIBLE_SECONDS} aria-label="Time until hidden">
          <ProgressTrack>
            <ProgressIndicator />
          </ProgressTrack>
        </Progress>
        <pre className="reveal-value" tabIndex={0}>{shown?.text}</pre>
        <div className="dialog-actions">
          <Button data-variant="solid" onClick={copy}><CopyIcon />Copy</Button>
        </div>
        <DialogClose className="dialog-x" aria-label="Hide now"><XIcon /></DialogClose>
      </DialogContent>
    </Dialog>
  )
}

const envKey = (e: RemoteEnv) => `${e.project}/${e.name}`

function Dashboard({ session, onSignedOut }: { session: Session; onSignedOut: () => void }) {
  const [envs, setEnvs] = useState<RemoteEnv[] | null>(null)
  const [selected, setSelected] = useState<string | null>(null)
  const [loaded, setLoaded] = useState<{ key: string; list: RemoteSecret[] } | null>(null)
  const [busy, setBusy] = useState('')
  const [shown, setShown] = useState<Shown | null>(null)
  const now = useNow()
  const hide = useCallback(() => setShown(null), [])

  const env = useMemo(() => envs?.find((e) => envKey(e) === selected) ?? null, [envs, selected])

  const failed = useCallback((e: unknown) => {
    if (e && typeof e === 'object' && 'status' in e && e.status === 401 && !('body' in e && (e.body as Record<string, unknown>).passkey_required)) {
      onSignedOut()
      return
    }
    toast.error(message(e))
  }, [onSignedOut])

  const refresh = useCallback(async () => {
    try {
      const list = await listEnvs()
      setEnvs(list)
      setSelected((cur) => (cur && list.some((e) => envKey(e) === cur) ? cur : list[0] ? envKey(list[0]) : null))
    } catch (e) {
      failed(e)
    }
  }, [failed])

  useEffect(() => { refresh() }, [refresh])

  useEffect(() => {
    if (!selected) return
    const [project, name] = selected.split('/')
    let live = true
    listSecrets({ project, name } as RemoteEnv).then((list) => { if (live) setLoaded({ key: selected, list }) }, failed)
    return () => { live = false }
  }, [selected, failed])
  const secrets = loaded && loaded.key === selected ? loaded.list : null

  function replace(updated: RemoteEnv) {
    setEnvs((list) => list?.map((e) => (envKey(e) === envKey(updated) ? { ...e, ...updated } : e)) ?? null)
  }

  async function show(name: string) {
    if (!env) return
    setBusy(name)
    try {
      const values = await reveal(env, [name])
      setShown({ title: name, text: values[name] ?? '' })
      if (env.unlock_ttl_seconds > 0) refresh()
    } catch (e) {
      failed(e)
    } finally {
      setBusy('')
    }
  }

  async function doUnlock() {
    if (!env) return
    setBusy('unlock')
    try {
      replace(await unlock(env))
      toast.success(`Unlocked ${envKey(env)}`, { description: 'Enrolled devices can read it until it locks again.' })
    } catch (e) {
      failed(e)
    } finally {
      setBusy('')
    }
  }

  async function doLock() {
    if (!env) return
    setBusy('lock')
    try {
      replace(await lock(env))
      toast.success(`Locked ${envKey(env)}`)
    } catch (e) {
      failed(e)
    } finally {
      setBusy('')
    }
  }

  async function out() {
    try {
      await signOut()
    } finally {
      onSignedOut()
    }
  }

  const remaining = env ? left(env.unlocked_until, now) : null

  return (
    <div className="remote">
      <header className="remote-top">
        <div className="brand">
          <div className="brand-mark"><LockIcon /></div>
          <div>
            <strong>mac-secrets</strong>
            <span className="muted">Signed in with {session.passkey}</span>
          </div>
        </div>
        <Button onClick={out}>Sign out</Button>
      </header>

      {envs !== null && envs.length === 0 ? (
        <div className="empty">
          <span className="empty-icon"><ShieldIcon /></span>
          <strong>No environments allow remote access</strong>
          <p>On the Mac, run <code>mac-secrets -p project/env env remote on</code>, then refresh.</p>
          <div className="row"><Button onClick={refresh}><RefreshIcon />Refresh</Button></div>
        </div>
      ) : (
        <div className="remote-body">
          <nav className="remote-envs" aria-label="Environments">
            <h2 className="section-label" id="env-label">Environments</h2>
            <Listbox
              aria-labelledby="env-label"
              value={selected}
              onValueChange={(v) => { if (v) setSelected(v as string) }}
            >
              {(envs ?? []).map((e) => {
                const unlocked = left(e.unlocked_until, now)
                return (
                  <ListboxItem key={envKey(e)} value={envKey(e)} className="remote-env">
                    <span className="mono">{envKey(e)}</span>
                    <span className={unlocked ? 'badge ok' : 'badge'}>{unlocked ? <UnlockIcon /> : <LockIcon />}{unlocked ? 'Unlocked' : e.unlock_ttl_seconds === 0 ? 'Always' : 'Locked'}</span>
                  </ListboxItem>
                )
              })}
            </Listbox>
          </nav>

          {env && (
            <section className="panel remote-secrets" aria-labelledby="secrets-title">
              <header className="panel-head">
                <div>
                  <h2 id="secrets-title" className="mono">{envKey(env)}</h2>
                  <p>{policyLabel(env.unlock_ttl_seconds)}{remaining ? ` · ${remaining}` : ''}</p>
                </div>
                {env.unlock_ttl_seconds > 0 && (
                  <div className="panel-actions">
                    {remaining
                      ? <Button onClick={doLock} disabled={busy === 'lock'}><LockIcon />Lock now</Button>
                      : <Button data-variant="solid" onClick={doUnlock} disabled={busy === 'unlock'}><UnlockIcon />Unlock</Button>}
                  </div>
                )}
              </header>
              {secrets === null ? (
                <p className="remote-loading muted">Loading…</p>
              ) : secrets.length === 0 ? (
                <p className="remote-loading muted">No secrets in this environment.</p>
              ) : (
                <ul className="remote-list">
                  {secrets.map((s) => (
                    <li key={s.name}>
                      <div>
                        <span className="mono secret-name">{s.name}</span>
                        <span className="muted mono">{s.hint ? `${s.hint}…` : '•••'}</span>
                      </div>
                      <Button onClick={() => show(s.name)} disabled={busy === s.name} aria-label={`Reveal ${s.name}`}>
                        <EyeIcon /><span>{busy === s.name ? 'Confirm…' : 'Reveal'}</span>
                      </Button>
                    </li>
                  ))}
                </ul>
              )}
            </section>
          )}
        </div>
      )}
      <RevealSheet shown={shown} onHide={hide} />
    </div>
  )
}

function takeEnrollToken(): string {
  if (location.pathname !== '/r/enroll' || location.hash.length < 2) return ''
  const token = location.hash.slice(1)
  history.replaceState(null, '', '/r/enroll')
  return token
}

const initialToken = takeEnrollToken()

export default function RemoteApp() {
  const [enrollToken, setEnrollToken] = useState(initialToken)
  const [session, setSession] = useState<Session | null | undefined>(initialToken ? null : undefined)

  useEffect(() => {
    if (!initialToken) getSession().then(setSession, () => setSession(null))
  }, [])

  const signedIn = useCallback((s: Session) => {
    setEnrollToken('')
    history.replaceState(null, '', '/r')
    setSession(s)
  }, [])
  const signedOut = useCallback(() => setSession(null), [])

  return (
    <>
      {session === undefined ? null : session ? (
        <Dashboard session={session} onSignedOut={signedOut} />
      ) : (
        <SignInGate onSession={signedIn} enrollToken={enrollToken} />
      )}
      <OverlayHost />
    </>
  )
}
