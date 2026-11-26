import { Button } from '@ui-sdk/react/button'
import { FolderIcon, LayersIcon, PlusIcon } from '../icons'
import { useVault } from '../vault'
import { LockMark } from './Access'
import { Empty, PageHeader, Panel } from './Page'

// Pages that work on one environment show this until the address names one. Nothing is chosen for you.
export function ChooseContext({ title, description }: { title: string; description: string }) {
  const { projects, currentProject, hrefFor, setCreating } = useVault()
  const list = currentProject ? [currentProject] : projects

  return (
    <div className="page">
      <PageHeader title={title} description={description} />
      {projects.length === 0 ? (
        <Panel>
          <Empty icon={<FolderIcon />} title="Create your first project">
            <p>A project holds the environments one app needs, like dev and prod. Secrets live in an environment.</p>
            <Button data-variant="solid" onClick={() => setCreating({ kind: 'project' })}><PlusIcon />New project</Button>
          </Empty>
        </Panel>
      ) : (
        <Panel
          title={currentProject ? `Choose an environment in ${currentProject.name}` : 'Choose an environment'}
          description={currentProject ? 'This page works on one environment at a time.' : 'Pick the project and environment to work in. You can switch any time from the bar at the top.'}
          actions={
            currentProject
              ? <Button onClick={() => setCreating({ kind: 'env', project: currentProject.name })}><PlusIcon />New environment</Button>
              : <Button onClick={() => setCreating({ kind: 'project' })}><PlusIcon />New project</Button>
          }
        >
          <ul className="picker">
            {list.map((p) => (
              <li key={p.name} className="picker-row">
                <span className="picker-project"><FolderIcon />{p.name}</span>
                <span className="picker-envs">
                  {p.environments.map((e) => (
                    <a key={e.name} className="picker-env" href={hrefFor({ project: p.name, env: e.name })}>
                      <LayersIcon />
                      {e.name}
                      <LockMark env={e} />
                      <span className="count">{e.secret_count}</span>
                    </a>
                  ))}
                  {p.environments.length === 0 && (
                    <button type="button" className="picker-env muted" onClick={() => setCreating({ kind: 'env', project: p.name })}>
                      <PlusIcon />Add an environment
                    </button>
                  )}
                </span>
              </li>
            ))}
          </ul>
        </Panel>
      )}
    </div>
  )
}
