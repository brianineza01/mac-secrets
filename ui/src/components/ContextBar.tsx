import {
  Command, CommandEmpty, CommandGroup, CommandGroupLabel, CommandInput, CommandItem, CommandItemIcon, CommandItemText, CommandList, CommandPage, CommandSeparator,
} from '@ui-sdk/react/command'
import { Field, FieldDescription, FieldLabel } from '@ui-sdk/react/field'
import { Input } from '@ui-sdk/react/input'
import { Popover, PopoverContent, PopoverTitle, PopoverTrigger } from '@ui-sdk/react/popover'
import { toast } from '@ui-sdk/react/toast'
import { useRef, useState } from 'react'
import { api, splitList, type Project } from '../api'
import { ArrowLeftIcon, CheckIcon, ChevronsIcon, FolderIcon, LayersIcon, LockIcon, PlusIcon, SearchIcon } from '../icons'
import { useVault } from '../vault'
import { LockAllRow, LockMark } from './Access'
import { FormDialog } from './FormDialog'
import { SyncChip } from './SyncPanel'

const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? '' : 's'}`

export function ContextBar() {
  const { selection, currentProject } = useVault()
  const projectTrigger = useRef<HTMLButtonElement>(null)
  const envTrigger = useRef<HTMLButtonElement>(null)

  return (
    <header className="topbar">
      <a className="topbar-brand" href="#/vault" aria-label="mac-secrets, vault overview">
        <span className="brand-mark"><LockIcon /></span>
        <strong>mac-secrets</strong>
      </a>
      <nav aria-label="Project and environment" className="crumbs">
        <span className="crumb-sep" aria-hidden="true">/</span>
        <ProjectSwitcher triggerRef={projectTrigger} />
        {currentProject && (
          <>
            <span className="crumb-sep" aria-hidden="true">/</span>
            <EnvSwitcher project={currentProject} triggerRef={envTrigger} />
          </>
        )}
      </nav>
      <div className="topbar-end">
        <SyncChip />
        <LockAllRow />
      </div>
      <CreateDialogs returnFocus={() => (selection.project ? envTrigger.current ?? projectTrigger.current : projectTrigger.current)} />
    </header>
  )
}

function ProjectSwitcher({ triggerRef }: { triggerRef: React.RefObject<HTMLButtonElement | null> }) {
  const { projects, selection, select, setCreating } = useVault()
  const [open, setOpen] = useState(false)
  const [pages, setPages] = useState<string[]>([])
  const [highlight, setHighlight] = useState<string | null>(null)
  const browsing = projects.find((p) => `envs:${p.name}` === pages.at(-1))

  // A project that has the environment you're on switches straight to it; any other asks which one.
  const keepsEnv = (p: Project) => Boolean(selection.env) && p.environments.some((e) => e.name === selection.env)

  function close() {
    setOpen(false)
  }

  return (
    <Popover
      open={open}
      onOpenChange={(next) => {
        setOpen(next)
        if (next) {
          setPages([])
          setHighlight(selection.project ? `p:${selection.project}` : null)
        }
      }}
    >
      <PopoverTrigger ref={triggerRef} className="crumb" data-empty={selection.project ? undefined : ''}>
        <FolderIcon />
        <span className="crumb-name">{selection.project || 'Choose a project'}</span>
        <span className="visually-hidden">, switch project</span>
        <ChevronsIcon className="crumb-chevron" />
      </PopoverTrigger>
      <PopoverContent className="switcher" align="start" sideOffset={6} initialFocus="[data-slot='command-input']">
        <PopoverTitle className="visually-hidden">Switch project</PopoverTitle>
        <Command
          pages={pages}
          onPagesChange={(next) => {
            setPages(next)
            const page = projects.find((p) => `envs:${p.name}` === next.at(-1))
            const same = page?.environments.find((e) => e.name === selection.env)
            setHighlight(page ? `e:${page.name}/${(same ?? page.environments[0])?.name}` : selection.project ? `p:${selection.project}` : null)
          }}
          value={highlight}
          onValueChange={setHighlight}
          onAction={(value) => {
            if (value === 'back') return setPages([])
            if (value === 'new-project') {
              close()
              return setCreating({ kind: 'project' })
            }
            if (value.startsWith('new-env:')) {
              close()
              return setCreating({ kind: 'env', project: value.slice(8) })
            }
            if (value.startsWith('p:')) {
              const next = projects.find((p) => p.name === value.slice(2))
              if (!next || !keepsEnv(next)) return
              close()
              return select({ project: next.name, env: selection.env })
            }
            if (value.startsWith('e:')) {
              const [project, env] = value.slice(2).split('/')
              close()
              select({ project, env })
            }
          }}
        >
          <div className="switcher-search">
            {browsing ? <ArrowLeftIcon /> : <SearchIcon />}
            <CommandInput
              aria-label={browsing ? `Find an environment in ${browsing.name}` : 'Find a project'}
              placeholder={browsing ? `Environments in ${browsing.name}` : 'Find a project…'}
              spellCheck={false}
            />
          </div>
          <CommandEmpty className="switcher-empty">{browsing ? 'No environment matches.' : 'No project matches.'}</CommandEmpty>
          <CommandList className="switcher-list">
            <CommandPage>
              <CommandGroup>
                <CommandGroupLabel className="switcher-label">Projects</CommandGroupLabel>
                {projects.map((p) => (
                  <CommandItem
                    key={p.name}
                    value={`p:${p.name}`}
                    label={p.name}
                    page={keepsEnv(p) ? undefined : `envs:${p.name}`}
                    className="switcher-item"
                    data-current={p.name === selection.project ? '' : undefined}
                  >
                    <CommandItemIcon><FolderIcon /></CommandItemIcon>
                    <CommandItemText className="switcher-name" />
                    <span className="switcher-meta">
                      {keepsEnv(p) ? selection.env : plural(p.environments.length, 'environment')}
                    </span>
                    {p.name === selection.project ? <CheckIcon className="switcher-check" aria-label="Current project" /> : <span className="switcher-check" />}
                  </CommandItem>
                ))}
              </CommandGroup>
              <CommandSeparator className="switcher-sep" />
              <CommandItem value="new-project" label="New project" className="switcher-item action">
                <CommandItemIcon><PlusIcon /></CommandItemIcon>
                New project…
              </CommandItem>
            </CommandPage>
            {projects.map((p) => (
              <CommandPage key={p.name} value={`envs:${p.name}`}>
                <CommandGroup>
                  <CommandGroupLabel className="switcher-label">Choose an environment in {p.name}</CommandGroupLabel>
                  {p.environments.map((e) => (
                    <CommandItem key={e.name} value={`e:${p.name}/${e.name}`} label={e.name} className="switcher-item">
                      <CommandItemIcon><LayersIcon /></CommandItemIcon>
                      <CommandItemText className="switcher-name" />
                      <LockMark env={e} />
                      <span className="switcher-meta">{plural(e.secret_count, 'secret')}</span>
                    </CommandItem>
                  ))}
                </CommandGroup>
                <CommandSeparator className="switcher-sep" />
                <CommandItem value={`new-env:${p.name}`} label="New environment" className="switcher-item action">
                  <CommandItemIcon><PlusIcon /></CommandItemIcon>
                  New environment in {p.name}…
                </CommandItem>
                <CommandItem value="back" label="Back to projects" className="switcher-item action">
                  <CommandItemIcon mirror><ArrowLeftIcon /></CommandItemIcon>
                  Back to projects
                </CommandItem>
              </CommandPage>
            ))}
          </CommandList>
        </Command>
      </PopoverContent>
    </Popover>
  )
}

function EnvSwitcher({ project, triggerRef }: { project: Project; triggerRef: React.RefObject<HTMLButtonElement | null> }) {
  const { selection, currentEnv, select, setCreating } = useVault()
  const [open, setOpen] = useState(false)

  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger ref={triggerRef} className="crumb" data-empty={currentEnv ? undefined : ''}>
        <LayersIcon />
        <span className="crumb-name">{currentEnv?.name ?? 'Choose an environment'}</span>
        {currentEnv && <LockMark env={currentEnv} />}
        <span className="visually-hidden">, switch environment</span>
        <ChevronsIcon className="crumb-chevron" />
      </PopoverTrigger>
      <PopoverContent className="switcher" align="start" sideOffset={6} initialFocus="[data-slot='command-input']">
        <PopoverTitle className="visually-hidden">Switch environment in {project.name}</PopoverTitle>
        <Command
          defaultValue={currentEnv ? `e:${currentEnv.name}` : null}
          onAction={(value) => {
            setOpen(false)
            if (value === 'new-env') return setCreating({ kind: 'env', project: project.name })
            select({ project: project.name, env: value.slice(2) })
          }}
        >
          <div className="switcher-search">
            <SearchIcon />
            <CommandInput aria-label={`Find an environment in ${project.name}`} placeholder="Find an environment…" spellCheck={false} />
          </div>
          <CommandEmpty className="switcher-empty">No environment matches.</CommandEmpty>
          <CommandList className="switcher-list">
            <CommandGroup>
              <CommandGroupLabel className="switcher-label">Environments in {project.name}</CommandGroupLabel>
              {project.environments.map((e) => (
                <CommandItem
                  key={e.name}
                  value={`e:${e.name}`}
                  label={e.name}
                  className="switcher-item"
                  data-current={e.name === selection.env ? '' : undefined}
                >
                  <CommandItemIcon><LayersIcon /></CommandItemIcon>
                  <CommandItemText className="switcher-name" />
                  <LockMark env={e} />
                  <span className="switcher-meta">{plural(e.secret_count, 'secret')}</span>
                  {e.name === selection.env ? <CheckIcon className="switcher-check" aria-label="Current environment" /> : <span className="switcher-check" />}
                </CommandItem>
              ))}
            </CommandGroup>
            <CommandSeparator className="switcher-sep" />
            <CommandItem value="new-env" label="New environment" className="switcher-item action">
              <CommandItemIcon><PlusIcon /></CommandItemIcon>
              New environment…
            </CommandItem>
          </CommandList>
        </Command>
      </PopoverContent>
    </Popover>
  )
}

function CreateDialogs({ returnFocus }: { returnFocus: () => HTMLElement | null }) {
  const { creating, setCreating, refresh } = useVault()
  const envProject = creating?.kind === 'env' ? creating.project : ''

  return (
    <>
      <FormDialog
        open={creating?.kind === 'project'}
        onOpenChange={(open) => { if (!open) setCreating(null) }}
        title="New project"
        description="A project groups the environments one app needs, such as dev, staging and prod."
        icon={<FolderIcon />}
        submitLabel="Create project"
        finalFocus={returnFocus}
        onSubmit={async (data) => {
          const name = String(data.get('name'))
          const environments = splitList(String(data.get('environments') ?? ''))
          if (environments.length === 0) throw new Error('Name at least one environment.')
          await api('projects', 'POST', { name, environments })
          await refresh({ project: name, env: environments[0] })
          toast.success(`Created ${name}`, { description: `Now in ${name}/${environments[0]}.` })
        }}
      >
        <Field name="name">
          <FieldLabel>Name</FieldLabel>
          <Input required maxLength={256} spellCheck={false} autoFocus placeholder="payments-api" />
        </Field>
        <Field name="environments">
          <FieldLabel>Environments</FieldLabel>
          <Input required spellCheck={false} placeholder="dev, staging, prod" />
          <FieldDescription>Comma separated. You'll start in the first one.</FieldDescription>
        </Field>
      </FormDialog>

      <FormDialog
        open={creating?.kind === 'env'}
        onOpenChange={(open) => { if (!open) setCreating(null) }}
        title="New environment"
        description={<>Adds an environment to <strong>{envProject}</strong>.</>}
        icon={<LayersIcon />}
        submitLabel="Create environment"
        finalFocus={returnFocus}
        onSubmit={async (data) => {
          const name = String(data.get('name'))
          await api('environments', 'POST', { project: envProject, name })
          await refresh({ project: envProject, env: name })
          toast.success(`Created ${envProject}/${name}`)
        }}
      >
        <Field name="name">
          <FieldLabel>Name</FieldLabel>
          <Input required maxLength={256} spellCheck={false} autoFocus placeholder="staging" />
        </Field>
      </FormDialog>
    </>
  )
}
