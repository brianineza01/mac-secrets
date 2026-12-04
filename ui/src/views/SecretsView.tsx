import { confirm } from '@ui-sdk/react/alert-dialog'
import { Button } from '@ui-sdk/react/button'
import { Checkbox, CheckboxIndicator } from '@ui-sdk/react/checkbox'
import { Input, InputGroup } from '@ui-sdk/react/input'
import { Menu, MenuContent, MenuItem, MenuSeparator, MenuTrigger } from '@ui-sdk/react/menu'
import { Switch, SwitchThumb } from '@ui-sdk/react/switch'
import { toast } from '@ui-sdk/react/toast'
import { Tooltip, TooltipContent, TooltipTrigger } from '@ui-sdk/react/tooltip'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { copyOnMac, removeEnvironment } from '../actions'
import { api, formatDate, query, relativeTime, type Secret } from '../api'
import { AccessStrip } from '../components/Access'
import { ChooseContext } from '../components/ChooseContext'
import { Empty, PageHeader, Panel, Stat } from '../components/Page'
import { PromptStatus } from '../components/Prompt'
import { ReceiveDialog } from '../components/ReceiveDialog'
import { RenameDialog, SecretDialog, type SecretTarget } from '../components/SecretDialogs'
import { ShareDialog, type ShareDialogTarget } from '../components/ShareDialog'
import { ClockIcon, CopyIcon, EyeIcon, FolderIcon, KeyIcon, LinkIcon, MoreIcon, PlusIcon, SearchIcon, SpinnerIcon, TrashIcon } from '../icons'
import { CONFIRM_DETAIL, usePrompting } from '../prompt'
import { errorMessage, useVault } from '../vault'

function latestChange(secrets: Secret[]) {
  let activeCount = 0
  let lastUpdated: string | undefined
  for (const s of secrets) {
    if (s.removed_at) continue
    activeCount++
    if (lastUpdated === undefined || s.updated_at > lastUpdated) lastUpdated = s.updated_at
  }
  return { activeCount, lastUpdated }
}

export function SecretsView() {
  const { selection, projects, currentEnv, currentProject: project, refresh, reveal, hide, clearAfter, setView } = useVault()
  const [secrets, setSecrets] = useState<Secret[]>([])
  const [loading, setLoading] = useState(false)
  const [showRemoved, setShowRemoved] = useState(false)
  const [filter, setFilter] = useState('')
  const [checked, setChecked] = useState<Set<string>>(new Set())
  const [editing, setEditing] = useState<SecretTarget | null>(null)
  const [renaming, setRenaming] = useState<string | null>(null)
  const [sharing, setSharing] = useState<ShareDialogTarget | null>(null)
  const [receiving, setReceiving] = useState(false)
  const environmentMenu = useRef<HTMLButtonElement>(null)
  const shareEnvironmentButton = useRef<HTMLButtonElement>(null)
  const shareSelectedButton = useRef<HTMLButtonElement>(null)
  const [busy, setBusy] = useState('')
  const waiting = usePrompting(busy !== '')
  const hasContext = Boolean(currentEnv)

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

  const context = `${selection.project}/${selection.env}`
  const [checkedContext, setCheckedContext] = useState(context)
  if (checkedContext !== context) {
    setCheckedContext(context)
    setChecked(new Set())
  }

  const afterChange = useCallback(async () => {
    hide()
    await Promise.all([refresh(), load()])
    setChecked(new Set())
  }, [hide, refresh, load])

  const visible = useMemo(() => {
    const needle = filter.trim().toLowerCase()
    return needle ? secrets.filter((s) => s.name.toLowerCase().includes(needle)) : secrets
  }, [secrets, filter])
  const active = useMemo(() => visible.filter((s) => !s.removed_at), [visible])
  const { activeCount, lastUpdated } = useMemo(() => latestChange(secrets), [secrets])
  const allChecked = active.length > 0 && active.every((s) => checked.has(s.name))
  const someChecked = active.some((s) => checked.has(s.name))
  const selectedNames = useMemo(
    () => secrets.filter((s) => !s.removed_at && checked.has(s.name)).map((s) => s.name),
    [secrets, checked],
  )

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

  if (!hasContext) {
    return (
      <ChooseContext title="Secrets" description="Values stay encrypted until you approve Touch ID or your Mac password." />
    )
  }

  return (
    <div className="page">
      <PageHeader
        title="Secrets"
        description="Values stay encrypted until you approve Touch ID or your Mac password."
        actions={
          <>
            <Menu
              onAction={(value) => {
                if (value === 'remove') return removeEnvironment(selection, () => refresh())
                if (value === 'export') setView('transfer')
                if (value === 'receive') setReceiving(true)
              }}
            >
              <MenuTrigger ref={environmentMenu} aria-label="Environment actions"><MoreIcon /></MenuTrigger>
              <MenuContent align="end">
                <MenuItem value="receive">Receive a link…</MenuItem>
                <MenuItem value="export">Import or export…</MenuItem>
                <MenuSeparator />
                <MenuItem value="remove" className="danger">Remove environment…</MenuItem>
              </MenuContent>
            </Menu>
            <Button ref={shareEnvironmentButton} disabled={activeCount === 0}
              onClick={() => setSharing({ ...selection, all: true, count: activeCount })}>
              <LinkIcon />Share environment
            </Button>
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
          {selectedNames.length > 0 && (
            <div className="selection-bar" role="group" aria-label={`${selectedNames.length} selected`}>
              <Button ref={shareSelectedButton} onClick={() => setSharing({ ...selection, names: selectedNames })}>
                <LinkIcon />Share selected ({selectedNames.length})
              </Button>
              <Button data-variant="destructive" onClick={() => remove(selectedNames)}>
                <TrashIcon />Remove {selectedNames.length}
              </Button>
              <Button onClick={() => setChecked(new Set())}>Clear selection</Button>
            </div>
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
                              if (value === 'share') setSharing({ ...selection, name: secret.name })
                              if (value === 'update') setEditing({ mode: 'update', name: secret.name })
                              if (value === 'rename') setRenaming(secret.name)
                              if (value === 'remove') return remove([secret.name])
                            }}
                          >
                            <MenuTrigger className="icon-button ghost" data-secret-menu={secret.name} aria-label={`More actions for ${secret.name}`}><MoreIcon /></MenuTrigger>
                            <MenuContent align="end">
                              <MenuItem value="share">Share…</MenuItem>
                              <MenuItem value="update">Replace value…</MenuItem>
                              <MenuItem value="rename">Rename…</MenuItem>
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

      {sharing && (
        <ShareDialog
          target={sharing}
          onClose={() => setSharing(null)}
          finalFocus={() => {
            if ('name' in sharing) return document.querySelector<HTMLElement>(`[data-secret-menu="${CSS.escape(sharing.name)}"]`)
            return ('all' in sharing ? shareEnvironmentButton : shareSelectedButton).current
          }}
        />
      )}
      {receiving && (
        <ReceiveDialog
          target={selection}
          onClose={() => setReceiving(false)}
          onSaved={afterChange}
          finalFocus={() => environmentMenu.current}
        />
      )}
      <SecretDialog target={editing} selection={selection} onClose={() => setEditing(null)} onSaved={afterChange} />
      <RenameDialog name={renaming} selection={selection} onClose={() => setRenaming(null)} onSaved={afterChange} />
    </div>
  )
}
