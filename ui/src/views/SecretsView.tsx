import { confirm } from '@ui-sdk/react/alert-dialog'
import { Button } from '@ui-sdk/react/button'
import { Checkbox, CheckboxIndicator } from '@ui-sdk/react/checkbox'
import { Input, InputGroup } from '@ui-sdk/react/input'
import { Menu, MenuContent, MenuItem, MenuSeparator, MenuTrigger } from '@ui-sdk/react/menu'
import { Switch, SwitchThumb } from '@ui-sdk/react/switch'
import { toast } from '@ui-sdk/react/toast'
import { Tooltip, TooltipContent, TooltipTrigger } from '@ui-sdk/react/tooltip'
import { useCallback, useEffect, useMemo, useState } from 'react'
import { copyOnMac, removeEnvironment, saveDefault } from '../actions'
import { api, formatDate, listShares, query, relativeTime, type CreatedShare, type Secret } from '../api'
import { AccessStrip } from '../components/Access'
import { Empty, PageHeader, Panel, Stat } from '../components/Page'
import { PromptStatus } from '../components/Prompt'
import { RenameDialog, SecretDialog, type SecretTarget } from '../components/SecretDialogs'
import { CreateShareDialog, ShareCreatedDialog, type ShareTarget } from '../components/ShareDialogs'
import { ClockIcon, CopyIcon, EyeIcon, FolderIcon, KeyIcon, LayersIcon, LinkIcon, MoreIcon, PlusIcon, SearchIcon, SpinnerIcon, StarIcon, TrashIcon } from '../icons'
import { CONFIRM_DETAIL, usePrompting } from '../prompt'
import { errorMessage, useVault } from '../vault'

export function SecretsView() {
  const { selection, projects, status, currentEnv, refresh, reveal, hide, clearAfter, setView } = useVault()
  const [secrets, setSecrets] = useState<Secret[]>([])
  const [loading, setLoading] = useState(false)
  const [showRemoved, setShowRemoved] = useState(false)
  const [filter, setFilter] = useState('')
  const [checked, setChecked] = useState<Set<string>>(new Set())
  const [editing, setEditing] = useState<SecretTarget | null>(null)
  const [renaming, setRenaming] = useState<string | null>(null)
  const [busy, setBusy] = useState('')
  const [sharing, setSharing] = useState<ShareTarget | null>(null)
  const [shareOrigin, setShareOrigin] = useState('')
  const [created, setCreated] = useState<CreatedShare | null>(null)
  const waiting = usePrompting(busy !== '')
  const hasContext = Boolean(selection.project && selection.env)
  const project = projects.find((p) => p.name === selection.project)
  const isDefault = status?.saved_context.project === selection.project && status?.saved_context.env === selection.env

  const load = useCallback(async () => {
    if (!selection.project || !selection.env) {
      setSecrets([])
      return
    }
    setLoading(true)
    try {
      setSecrets(await api<Secret[]>('secrets?' + query({ ...selection, removed: showRemoved })))
    } catch (error) {
      toast.error(errorMessage(error))
    } finally {
      setLoading(false)
    }
  }, [selection, showRemoved])

  useEffect(() => {
    load().then(() => setChecked(new Set()))
  }, [load])

  const afterChange = useCallback(async () => {
    hide()
    await Promise.all([refresh(), load()])
    setChecked(new Set())
  }, [hide, refresh, load])

  const visible = useMemo(() => {
    const needle = filter.trim().toLowerCase()
    return needle ? secrets.filter((s) => s.name.toLowerCase().includes(needle)) : secrets
  }, [secrets, filter])
  const active = visible.filter((s) => !s.removed_at)
  const activeCount = secrets.filter((s) => !s.removed_at).length
  const lastUpdated = secrets.filter((s) => !s.removed_at).map((s) => s.updated_at).sort().at(-1)
  const allChecked = active.length > 0 && active.every((s) => checked.has(s.name))
  const someChecked = active.some((s) => checked.has(s.name))

  function toggle(name: string, on: boolean) {
    setChecked((prev) => {
      const next = new Set(prev)
      if (on) next.add(name)
      else next.delete(name)
      return next
    })
  }

  async function revealSecret(name: string) {
    const context = { ...selection }
    try {
      await reveal(name, async () => (await api<Record<string, string>>('reveal', 'POST', { ...context, names: [name] }))[name], {
        copy: () => api('copy', 'POST', { ...context, name, clear_after: clearAfter }),
      })
    } catch (error) {
      toast.error(errorMessage(error))
    }
  }

  // Reads can show the Touch ID sheet, so the pressed button stays marked until the request resolves.
  async function read(key: string, run: () => Promise<unknown>) {
    if (busy) return
    setBusy(key)
    try {
      await run()
    } finally {
      setBusy('')
    }
  }

  async function remove(names: string[]) {
    const many = names.length > 1
    const yes = await confirm({
      title: many ? `Remove ${names.length} secrets?` : `Remove ${names[0]}?`,
      description: 'The stored values are wiped. History keeps a record of the removal. One Touch ID approval covers the request.',
      confirmLabel: 'Remove',
    })
    if (!yes) return
    try {
      await api('secrets/remove', 'POST', { ...selection, names })
      await afterChange()
      toast.success(many ? `Removed ${names.length} secrets` : `Removed ${names[0]}`)
    } catch (error) {
      toast.error(errorMessage(error))
    }
  }

  async function share(target: ShareTarget) {
    try {
      setShareOrigin((await listShares(false)).origin)
    } catch {
      setShareOrigin('')
    }
    setSharing(target)
  }

  if (!hasContext) {
    return (
      <div className="page">
        <PageHeader title="Secrets" description="Pick an environment in the sidebar, or create a project to begin." />
        <Panel>
          <Empty icon={<FolderIcon />} title={projects.length ? 'No environment selected' : 'Your vault is empty'}>
            <p>{projects.length ? 'Choose an environment from the sidebar.' : 'Use the + next to Projects in the sidebar to create your first project.'}</p>
          </Empty>
        </Panel>
      </div>
    )
  }

  return (
    <div className="page">
      <PageHeader
        eyebrow={<><FolderIcon />{selection.project}<span className="sep">/</span><LayersIcon />{selection.env}{isDefault && <span className="badge accent"><StarIcon />Default</span>}</>}
        title="Secrets"
        description="Values stay encrypted until you approve Touch ID or your Mac password."
        actions={
          <>
            <Menu
              onAction={(value) => {
                if (value === 'default') return saveDefault(selection, () => refresh())
                if (value === 'remove') return removeEnvironment(selection, () => refresh())
                if (value === 'export') setView('transfer')
                if (value === 'share') return share({ all: true })
              }}
            >
              <MenuTrigger aria-label="Environment actions"><MoreIcon /></MenuTrigger>
              <MenuContent align="end">
                <MenuItem value="default" disabled={isDefault}>Make default for the CLI</MenuItem>
                <MenuItem value="export">Import or export…</MenuItem>
                <MenuItem value="share" disabled={activeCount === 0}>Share environment…</MenuItem>
                <MenuSeparator />
                <MenuItem value="remove" className="danger">Remove environment…</MenuItem>
              </MenuContent>
            </Menu>
            <Button data-variant="solid" onClick={() => setEditing({ mode: 'add' })}><PlusIcon />Add secret</Button>
          </>
        }
      />

      {currentEnv && <AccessStrip env={currentEnv} />}

      <div className="stats">
        <Stat icon={<KeyIcon />} label="In this environment" value={activeCount} hint={`${project?.environments.length ?? 0} environments in ${selection.project}`} />
        <Stat icon={<FolderIcon />} label="In this project" value={project?.secret_count ?? 0} hint={`${projects.length} project${projects.length === 1 ? '' : 's'} in the vault`} />
        <Stat icon={<ClockIcon />} label="Last change" value={relativeTime(lastUpdated)} hint={lastUpdated ? formatDate(lastUpdated) : 'Nothing stored yet'} />
      </div>

      <Panel className="table-panel">
        <div className="table-toolbar">
          <InputGroup className="search">
            <SearchIcon />
            <Input aria-label="Filter secrets" placeholder="Filter by name" value={filter} onValueChange={setFilter} spellCheck={false} />
          </InputGroup>
          <label className="inline-switch">
            <Switch checked={showRemoved} onCheckedChange={setShowRemoved}><SwitchThumb /></Switch>
            Show removed
          </label>
          {someChecked && (
            <Button onClick={() => share({ names: [...checked] })}>
              <LinkIcon />Share {checked.size}
            </Button>
          )}
          {someChecked && (
            <Button data-variant="destructive" onClick={() => remove([...checked])}>
              <TrashIcon />Remove {checked.size}
            </Button>
          )}
          <PromptStatus waiting={waiting} className="grow" />
        </div>

        {visible.length === 0 ? (
          <Empty icon={<KeyIcon />} title={loading ? 'Loading…' : filter ? 'No matching secrets' : 'No secrets here yet'}>
            {!loading && !filter && (
              <>
                <p>Add one by hand, generate a random value, or import a .env file.</p>
                <div className="row">
                  <Button onClick={() => setView('transfer')}>Import a file</Button>
                  <Button data-variant="solid" onClick={() => setEditing({ mode: 'add' })}><PlusIcon />Add secret</Button>
                </div>
              </>
            )}
          </Empty>
        ) : (
          <div className="table-scroll">
            <table className="table">
              <thead>
                <tr>
                  <th className="col-check">
                    <Checkbox
                      aria-label="Select all"
                      checked={allChecked ? true : someChecked ? 'indeterminate' : false}
                      disabled={active.length === 0}
                      onCheckedChange={() => setChecked(allChecked ? new Set() : new Set(active.map((s) => s.name)))}
                    >
                      <CheckboxIndicator />
                    </Checkbox>
                  </th>
                  <th>Name</th>
                  <th>Hint</th>
                  <th>Updated</th>
                  <th>Created</th>
                  <th className="col-actions"><span className="visually-hidden">Actions</span></th>
                </tr>
              </thead>
              <tbody>
                {visible.map((secret) => (
                  <tr key={secret.name + (secret.removed_at ?? '')} data-removed={secret.removed_at ? '' : undefined}>
                    <td className="col-check">
                      {!secret.removed_at && (
                        <Checkbox aria-label={`Select ${secret.name}`} checked={checked.has(secret.name)} onCheckedChange={(on) => toggle(secret.name, on === true)}>
                          <CheckboxIndicator />
                        </Checkbox>
                      )}
                    </td>
                    <td>
                      <span className="secret-name">{secret.name}</span>
                      {secret.removed_at && <span className="badge danger">Removed {relativeTime(secret.removed_at)}</span>}
                    </td>
                    <td>{secret.hint ? <code className="hint">{secret.hint}…</code> : <span className="muted">—</span>}</td>
                    <td title={formatDate(secret.updated_at)}>{relativeTime(secret.updated_at)}</td>
                    <td className="muted" title={formatDate(secret.created_at)}>{formatDate(secret.created_at)}</td>
                    <td className="col-actions">
                      {!secret.removed_at && (
                        <div className="row-actions">
                          <Tooltip>
                            <TooltipTrigger
                              aria-label={`Reveal ${secret.name}`}
                              className="icon-button ghost"
                              aria-busy={busy === `reveal:${secret.name}` || undefined}
                              data-pending={waiting && busy === `reveal:${secret.name}` ? '' : undefined}
                              onClick={() => read(`reveal:${secret.name}`, () => revealSecret(secret.name))}
                            >
                              {waiting && busy === `reveal:${secret.name}` ? <SpinnerIcon className="spin" /> : <EyeIcon />}
                            </TooltipTrigger>
                            <TooltipContent>{waiting && busy === `reveal:${secret.name}` ? CONFIRM_DETAIL : 'Reveal for 30 seconds'}</TooltipContent>
                          </Tooltip>
                          <Tooltip>
                            <TooltipTrigger
                              aria-label={`Copy ${secret.name}`}
                              className="icon-button ghost"
                              aria-busy={busy === `copy:${secret.name}` || undefined}
                              data-pending={waiting && busy === `copy:${secret.name}` ? '' : undefined}
                              onClick={() => read(`copy:${secret.name}`, () => copyOnMac(selection, secret.name, clearAfter))}
                            >
                              {waiting && busy === `copy:${secret.name}` ? <SpinnerIcon className="spin" /> : <CopyIcon />}
                            </TooltipTrigger>
                            <TooltipContent>{waiting && busy === `copy:${secret.name}` ? CONFIRM_DETAIL : 'Copy on Mac, auto-clears'}</TooltipContent>
                          </Tooltip>
                          <Menu
                            onAction={(value) => {
                              if (value === 'update') setEditing({ mode: 'update', name: secret.name })
                              if (value === 'rename') setRenaming(secret.name)
                              if (value === 'share') return share({ names: [secret.name] })
                              if (value === 'remove') return remove([secret.name])
                            }}
                          >
                            <MenuTrigger className="icon-button ghost" aria-label={`More actions for ${secret.name}`}><MoreIcon /></MenuTrigger>
                            <MenuContent align="end">
                              <MenuItem value="update">Replace value…</MenuItem>
                              <MenuItem value="rename">Rename…</MenuItem>
                              <MenuItem value="share">Share…</MenuItem>
                              <MenuSeparator />
                              <MenuItem value="remove" className="danger">Remove…</MenuItem>
                            </MenuContent>
                          </Menu>
                        </div>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      <SecretDialog target={editing} selection={selection} onClose={() => setEditing(null)} onSaved={afterChange} />
      <RenameDialog name={renaming} selection={selection} onClose={() => setRenaming(null)} onSaved={afterChange} />
      <CreateShareDialog
        target={sharing}
        selection={selection}
        origin={shareOrigin}
        onClose={() => setSharing(null)}
        onCreated={(next) => {
          setChecked(new Set())
          setCreated(next)
        }}
      />
      <ShareCreatedDialog created={created} onClose={() => setCreated(null)} />
    </div>
  )
}
