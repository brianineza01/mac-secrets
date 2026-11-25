import { Button } from '@ui-sdk/react/button'
import { Field, FieldDescription, FieldLabel } from '@ui-sdk/react/field'
import { Input } from '@ui-sdk/react/input'
import { Menu, MenuContent, MenuItem, MenuSeparator, MenuTrigger } from '@ui-sdk/react/menu'
import { toast } from '@ui-sdk/react/toast'
import { useEffect, useState } from 'react'
import { removeProject } from '../actions'
import { api, listShares, splitList } from '../api'
import {
  ActivityIcon, DiceIcon, FingerprintIcon, FolderIcon, KeyIcon, LayersIcon, LinkIcon, LockIcon, MoreIcon, PlusIcon, ShieldIcon, StarIcon, TransferIcon,
} from '../icons'
import { useVault, type View } from '../vault'
import { LockAllRow, LockMark } from './Access'
import { FormDialog } from './FormDialog'

const NAV: { view: View; label: string; icon: React.ReactNode }[] = [
  { view: 'secrets', label: 'Secrets', icon: <KeyIcon /> },
  { view: 'shares', label: 'Shares', icon: <LinkIcon /> },
  { view: 'transfer', label: 'Import & export', icon: <TransferIcon /> },
  { view: 'activity', label: 'Activity', icon: <ActivityIcon /> },
  { view: 'generate', label: 'Generator', icon: <DiceIcon /> },
  { view: 'vault', label: 'Vault', icon: <ShieldIcon /> },
]

export function Sidebar() {
  const { projects, status, selection, view, select, setView, refresh, pendingShares, setPendingShares } = useVault()
  const [newProject, setNewProject] = useState(false)
  const [envFor, setEnvFor] = useState<string | null>(null)
  const saved = status?.saved_context

  // Checked on load and when the tab returns, never on a timer, so the UI can still shut down when idle.
  useEffect(() => {
    const check = () => {
      if (!document.hidden) listShares(false).then((list) => setPendingShares(list.pending.length)).catch(() => {})
    }
    check()
    document.addEventListener('visibilitychange', check)
    return () => document.removeEventListener('visibilitychange', check)
  }, [setPendingShares])

  return (
    <aside className="sidebar">
      <div className="brand">
        <span className="brand-mark"><LockIcon /></span>
        <div>
          <strong>mac-secrets</strong>
          <span>Local vault</span>
        </div>
      </div>

      <nav aria-label="Workspace" className="nav">
        {NAV.map((item) => (
          <button
            key={item.view}
            type="button"
            className="nav-item"
            aria-current={view === item.view ? 'page' : undefined}
            onClick={() => setView(item.view)}
          >
            {item.icon}
            <span>{item.label}</span>
            {item.view === 'shares' && pendingShares > 0 && (
              <span className="count attention">{pendingShares}<span className="visually-hidden"> waiting for approval</span></span>
            )}
          </button>
        ))}
      </nav>

      <div className="sidebar-section">
        <div className="section-label">
          <span>Projects</span>
          <Button aria-label="New project" className="icon-button" onClick={() => setNewProject(true)}><PlusIcon /></Button>
        </div>
        <nav aria-label="Projects and environments" className="tree">
          {projects.length === 0 && <p className="sidebar-empty">No projects yet. Create one to start storing secrets.</p>}
          {projects.map((project) => (
            <div key={project.name} className="tree-project">
              <div className="tree-project-row">
                <FolderIcon />
                <span className="tree-project-name" title={project.name}>{project.name}</span>
                <Menu
                  onAction={(value) => {
                    if (value === 'env') setEnvFor(project.name)
                    if (value === 'remove') return removeProject(project.name, () => refresh())
                  }}
                >
                  <MenuTrigger className="icon-button ghost" aria-label={`${project.name} actions`}><MoreIcon /></MenuTrigger>
                  <MenuContent align="start">
                    <MenuItem value="env">New environment…</MenuItem>
                    <MenuSeparator />
                    <MenuItem value="remove" className="danger">Remove project…</MenuItem>
                  </MenuContent>
                </Menu>
              </div>
              {project.environments.map((env) => {
                const active = selection.project === project.name && selection.env === env.name
                const isDefault = saved?.project === project.name && saved?.env === env.name
                return (
                  <button
                    key={env.name}
                    type="button"
                    className="tree-env"
                    aria-current={active ? 'true' : undefined}
                    onClick={() => {
                      select({ project: project.name, env: env.name })
                      if (view === 'vault' || view === 'generate') setView('secrets')
                    }}
                  >
                    <LayersIcon />
                    <span className="tree-env-name">{env.name}</span>
                    {isDefault && <StarIcon className="default-star" aria-label="Default context" />}
                    <LockMark env={env} />
                    <span className="count">{env.secret_count}</span>
                  </button>
                )
              })}
              {project.environments.length === 0 && (
                <button type="button" className="tree-env muted" onClick={() => setEnvFor(project.name)}>
                  <PlusIcon /><span>Add environment</span>
                </button>
              )}
            </div>
          ))}
        </nav>
      </div>

      <LockAllRow />

      <footer className="sidebar-foot">
        <FingerprintIcon />
        <div>
          <strong>{status?.auth.Available ? `${status.auth.Biometry || 'Mac password'} protected` : 'Authentication unavailable'}</strong>
          <span>127.0.0.1 only · idle shutdown</span>
        </div>
      </footer>

      <FormDialog
        open={newProject}
        onOpenChange={setNewProject}
        title="New project"
        description="Group environments such as dev, staging and prod."
        icon={<FolderIcon />}
        submitLabel="Create project"
        onSubmit={async (data) => {
          const name = String(data.get('name'))
          const environments = splitList(String(data.get('environments') ?? ''))
          await api('projects', 'POST', { name, environments })
          await refresh({ project: name, env: environments[0] })
          setView('secrets')
          toast.success(`Created project ${name}`)
        }}
      >
        <Field name="name">
          <FieldLabel>Name</FieldLabel>
          <Input required maxLength={256} spellCheck={false} autoFocus placeholder="payments-api" />
        </Field>
        <Field name="environments">
          <FieldLabel>Environments</FieldLabel>
          <Input spellCheck={false} placeholder="dev, staging, prod" />
          <FieldDescription>Comma separated. Leave empty for a single “default” environment.</FieldDescription>
        </Field>
      </FormDialog>

      <FormDialog
        open={envFor !== null}
        onOpenChange={(open) => { if (!open) setEnvFor(null) }}
        title="New environment"
        description={<>Adds an environment to <strong>{envFor}</strong>.</>}
        icon={<LayersIcon />}
        submitLabel="Create environment"
        onSubmit={async (data) => {
          const name = String(data.get('name'))
          const project = envFor ?? ''
          await api('environments', 'POST', { project, name })
          await refresh({ project, env: name })
          setView('secrets')
          toast.success(`Created ${project}/${name}`)
        }}
      >
        <Field name="name">
          <FieldLabel>Name</FieldLabel>
          <Input required maxLength={256} spellCheck={false} autoFocus placeholder="staging" />
        </Field>
      </FormDialog>
    </aside>
  )
}

